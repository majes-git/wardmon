"""Netzwerkscan, Freigabe und SNMP. Vorher: testenv/run.sh --hosts 100 --services 1, agent/build.sh, Benutzer wie bei
test_e2e.py. Das Image test-snmpd ist ein Ubuntu mit snmpd und stellt einen Switch mit SNMPv3 dar."""
import json
import os
import re
import time
import unittest

from tests import test_proxmox
from tests.test_agent import AGENT, ROOT, last, service, sh, token, wait
from tests.test_e2e import csrf, login
from tests.test_proxmox import D, objects

NET = "172.31.50"
WEB = """
import http.server, socket, ssl, threading
s = socket.create_server(("", 9100))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"<title>Drucker\\n Etage 2</title>")
h = http.server.ThreadingHTTPServer(("", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tls/c", "/tls/k")
h.socket = c.wrap_socket(h.socket, server_side=True); h.serve_forever()
"""


def snmpd(oper: int, alias: str = "Uplink zum Router") -> str:
    base = ".1.3.6.1.2.1"
    return "\n".join([
        "agentaddress udp:161", 'createUser monitor SHA-256 "auth-geheim" AES "priv-geheim"', "rouser monitor authpriv",
        "sysName sw-test", "sysDescr Testswitch 24 Ports",
        f'override {base}.31.1.1.1.18.2 octet_str "{alias}"', f"override {base}.2.2.1.8.2 integer {oper}",
        f"override {base}.31.1.1.1.15.2 gauge 1000", ""])


def host(name):
    return objects("hosts", host=name).get(name)


class Network(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        conf = (ROOT / "deploy/agenten.conf.example").read_text()
        (D / "agenten.conf").write_text(conf.replace('  /* "hq"', '  "hq" = [ "helfer" ]\n  /* "hq"'))
        test_proxmox.Proxmox.configure()
        cls.tearDownClass()
        cls.op = login("max", os.environ["OP_PASSWORD"])
        for name in ("drucker-2", "sw-test"):  # Reste eines abgebrochenen Laufs
            if host(name):
                cls.post(cls, "remove", host=name)
        sh("docker", "network", "create", "--subnet", f"{NET}.0/24", "scannetz")
        tls = D.parent / "drucker"
        tls.mkdir(exist_ok=True)
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tls}/k", "-out", f"{tls}/c", "-days", "5",
           "-subj", "/CN=drucker.firma.test")
        (tls / "web.py").write_text(WEB)
        cls.conf = D.parent / "snmpd.conf"
        cls.conf.write_text(snmpd(1))
        sh("docker", "run", "-d", "--init", "--name", "nz-switch", "--network", "scannetz", "--ip", f"{NET}.10", "-v",
           f"{cls.conf}:/etc/snmp/snmpd.conf:ro", "test-snmpd", "sh", "-c", "while :; do snmpd -f -Lo; sleep 1; done")
        cls.printer(20)
        sh("docker", "run", "-d", "--init", "--name", "nz-verboten", "--network", "scannetz", "--ip", f"{NET}.30", "debian:12",
           "sleep", "infinity")
        sh("docker", "run", "-d", "--init", "--name", "nz-helfer", "--hostname", "helfer", "--network", "scannetz", "--ip", f"{NET}.2",
           "-v", f"{AGENT}:/agent:ro", "debian:12", "sleep", "infinity")
        netz = {"netze": [f"{NET}.0/24"], "ausschluss": [f"{NET}.30/32", f"{NET}.1/32"], "suche_minuten": 5,
                "snmp": [{"community": "public"},
                         {"benutzer": "monitor", "auth_passwort": "auth-geheim", "priv_passwort": "priv-geheim"}]}
        sh("docker", "exec", "nz-helfer", "sh", "-c", "mkdir -p /etc/wardmon-agent; umask 077; "
           f"echo '{json.dumps(netz)}' > /etc/wardmon-agent/netz.json")
        sh("docker", "exec", "nz-helfer", "/agent", "install", "-ohne-dienst",
           "-token", token(*(["--ersetzen", "helfer"] if host("helfer") else [])), "-server", "10.99.0.11")
        cls.restart()

    @classmethod
    def tearDownClass(cls):
        sh("docker", "rm", "-f", *(f"nz-{n}" for n in ("helfer", "switch", "drucker", "verboten")), ok=False)
        sh("docker", "network", "rm", "scannetz", ok=False)

    @classmethod
    def printer(cls, ip):
        sh("docker", "rm", "-f", "nz-drucker", ok=False)
        sh("docker", "run", "-d", "--init", "--name", "nz-drucker", "--network", "scannetz", "--ip", f"{NET}.{ip}",
           "--mac-address", "02:00:00:00:50:20", "-v", f"{D.parent}/drucker:/tls:ro", "--user", "0", "--entrypoint", "python",
           "wardmon:0.7", "/tls/web.py")

    @staticmethod
    def restart():
        """Neustart löst Suche und Bericht sofort aus."""
        sh("docker", "restart", "-t", "1", "nz-helfer")
        sh("docker", "exec", "-d", "nz-helfer", "sh", "-c", "/agent run >> /log 2>&1")

    def post(self, action, **data):
        return self.op.post(f"/network/{action}", data={"csrf": csrf(self.op, "/network"), **data})

    def found(self):
        return {f["ip"]: f for f in (host("helfer") or {"vars": {}})["vars"].get("netz_funde") or []}

    def test_1_discovery(self):
        wait(self.found, 100, "keine Funde")
        f = self.found()
        self.assertEqual(set(f), {f"{NET}.10", f"{NET}.20"}, f)  # ohne Ausgeschlossene und den Hilfsrechner selbst
        self.assertEqual((f[f"{NET}.10"]["kind"], f[f"{NET}.10"]["snmp"]), ("Netzwerkgerät", "Testswitch 24 Ports"))
        self.assertEqual(f[f"{NET}.20"]["kind"], "Drucker")
        self.assertIn({"port": 443, "info": "Drucker Etage 2"}, f[f"{NET}.20"]["ports"])
        html = self.op.get("/network").text
        self.assertIn("Testswitch 24 Ports", html)
        self.assertNotIn("geheim", html)

    def test_2_approve(self):
        f = self.found()
        switch, printer = f[f"{NET}.10"]["key"], f[f"{NET}.20"]["key"]
        self.assertEqual(self.post("approve", helper="helfer", key=switch, name="fw-rz").status_code, 409)  # Name vergeben
        self.assertEqual(self.post("approve", helper="helfer", key=switch, name="sw test!").status_code, 422)
        ro = login("gast", os.environ["RO_PASSWORD"])
        r = ro.post("/network/approve", data={"csrf": csrf(ro, "/alerts"), "helper": "helfer", "key": switch, "name": "x"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.post("approve", helper="helfer", key=switch, name="sw-test", snmp="true").status_code, 303)
        self.assertEqual(self.post("approve", helper="helfer", key=printer, name="drucker-2", parent="sw-test",
                                   ports=[443, 22]).status_code, 303)
        self.assertEqual(host("drucker-2")["vars"]["netz_ports"], [443])  # Nur Gefundenes lässt sich wählen
        self.restart()
        wait(lambda: last("sw-test", "snmp"), 90, "kein SNMP-Ergebnis")
        s = objects("services", filter='host.name=="sw-test"')
        port = next(n for n in s if re.search(r"!port-", n))
        self.assertEqual((s[port]["state"], s[port]["display_name"].split(": ")[1]), (0, "Uplink zum Router"))
        self.assertEqual(host("sw-test")["state"], 0)
        wait(lambda: last("drucker-2", "zertifikat-443"), 20, "kein Zertifikat")
        self.assertEqual(service("drucker-2", "zertifikat-443")["state"], 2)  # läuft in 5 Tagen ab
        self.assertIn("drucker-2!netz-sw-test", objects("dependencies"))
        self.assertFalse(self.found())

    def test_3_port_down(self):
        self.conf.write_text(snmpd(2))
        sh("docker", "exec", "nz-switch", "sh", "-c", "kill $(pidof snmpd)")
        self.restart()

        def down():
            s = objects("services", filter='host.name=="sw-test"')
            return any("!port-" in n and a["state"] == 2 for n, a in s.items())
        wait(down, 90, "Portausfall nicht erkannt")

    def test_4_new_address_and_outage(self):
        self.printer(77)
        self.restart()
        wait(lambda: host("drucker-2")["address"] == f"{NET}.77", 100, "neue Adresse nicht übernommen")
        sh("docker", "stop", "-t", "1", "nz-drucker")
        self.restart()
        wait(lambda: host("drucker-2")["state"] == 1, 100, "Ausfall nicht erkannt")

    def test_5_only_listed_helpers(self):
        (D / "agenten.conf").write_text((ROOT / "deploy/agenten.conf.example").read_text())
        test_proxmox.Proxmox.configure()
        sh("docker", "restart", "mon1-agent-gateway-1", "mon2-agent-gateway-1")
        time.sleep(5)
        self.restart()
        wait(lambda: "nicht als Hilfsrechner eingetragen" in sh("docker", "exec", "nz-helfer", "cat", "/log"), 60, "nicht abgelehnt")

    def test_6_remove(self):
        self.assertEqual(self.post("remove", host="fw-rz").status_code, 409)
        self.assertEqual(self.post("remove", host="sw-test").status_code, 303)
        self.assertIsNone(host("sw-test"))
        self.assertTrue(host("fw-rz"))


if __name__ == "__main__":
    unittest.main()
