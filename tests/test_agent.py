"""Agent in echten Distributionen gegen das Testnetz. Vorher: testenv/run.sh --hosts 100 --services 1, agent/build.sh.
Den SRV-Record liefert dnsmasq auf 10.99.0.1."""
import os
import subprocess
import time
import unittest
from pathlib import Path

from tests import test_proxmox
from tests.test_proxmox import IPS, TOKEN, Cluster, D, objects, sync

ROOT = Path(__file__).parent.parent
AGENT = ROOT / "deploy/agent-dist/wardmon-agent-linux-amd64"
IMAGES = {"deb1": "debian:12", "ubu1": "ubuntu:24.04", "rocky1": "rockylinux/rockylinux:9"}
MACS = {"deb1": "02:00:00:00:00:01", "ubu1": "02:00:00:00:00:02", "rocky1": "02:00:00:00:00:03"}


def sh(*cmd, ok=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    assert not ok or r.returncode == 0, f"{cmd}: {r.stdout}{r.stderr}"
    return r.stdout.strip() if ok else r.stdout + r.stderr


def token(*args, node="mon1"):
    return sh(str(D.parent.parent / node / "deploy/agent-token.sh"), *args,
              env={**os.environ, "COMPOSE_PROJECT_NAME": node, "COMPOSE_FILE": "compose.yml:compose.test.yml"})


def start(name, image, mac, hostname=None):
    sh("docker", "rm", "-f", f"ag-{name}", ok=False)
    sh("docker", "run", "-d", "--init", "--name", f"ag-{name}", "--hostname", hostname or f"{name}.firma.test", "--mac-address",
       mac, "--dns", "10.99.0.1", "--dns-search", "firma.test", "-v", f"{AGENT}:/agent:ro", "-v", "/daten", image, "sleep", "infinity")


def enroll(name, tok, *args, ok=True):
    return sh("docker", "exec", f"ag-{name}", "/agent", "install", "-ohne-dienst", "-token", tok, *args, ok=ok)


def run(name):
    sh("docker", "exec", "-d", f"ag-{name}", "sh", "-c", "/agent run >> /log 2>&1")


def kill(name):
    sh("docker", "exec", f"ag-{name}", "sh", "-c", "kill $(grep -l '^/agent' /proc/[0-9]*/cmdline | cut -d/ -f3)", ok=False)


def wait(check, seconds, text):
    end = time.time() + seconds
    while time.time() < end:
        if r := check():
            return r
        time.sleep(1)
    raise AssertionError(text)


def service(host, name):
    return objects("services", service=f"{host}!{name}").get(f"{host}!{name}")


def last(host, name="agent"):
    s = service(host, name)
    return s["last_check"] if s else 0


class Agent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f = (ROOT / "deploy/agenten.conf.example").read_text().replace("AgentFrist = 5m", "AgentFrist = 80s")
        (D / "agenten.conf").write_text(f.replace("platte = [ 85, 95 ]", "platte = [ 0, 100 ]"))
        for ip in IPS.values():
            sh("ip", "addr", "replace", f"{ip}/32", "dev", "lo")
        c = cls.c = Cluster("rz", {n: IPS[n] for n in ("pve-a", "pve-b")})
        c.guest(201, "ubuntu-vm", "pve-a", net0=f"virtio={MACS['ubu1'].upper()},bridge=vmbr0")
        (D / "proxmox.conf").write_text(f'const ProxmoxQuellen = {{ "rz" = {{ token = "{TOKEN}"\nserver = {{ ' + ", ".join(
            f'"{ip}" = "{c.fingerprints[n]}"' for n, ip in c.nodes.items()) + " } } }\n")
        test_proxmox.Proxmox.configure()
        cls.dns = subprocess.Popen(["dnsmasq", "-k", "--no-resolv", "--no-hosts", "--bind-interfaces", "--listen-address=10.99.0.1",
                                    "--address=/m1.firma.test/10.99.0.11", "--address=/m2.firma.test/10.99.0.12",
                                    "--srv-host=_wardmon-agent._tcp.firma.test,m1.firma.test,8444,10",
                                    "--srv-host=_wardmon-agent._tcp.firma.test,m2.firma.test,8444,20"])
        sync()
        for n in IMAGES:
            start(n, IMAGES[n], MACS[n])

    @classmethod
    def tearDownClass(cls):
        cls.dns.terminate()
        sh("docker", "rm", "-f", *(f"ag-{n}" for n in [*IMAGES, "neu"]), ok=False)

    def test_1_enroll_finds_server_by_srv(self):
        t = token()
        for n in IMAGES:
            self.assertIn("Registriert als", enroll(n, t, ok=False))
            run(n)
        for host in ("deb1.firma.test", "ubuntu-vm", "rocky1.firma.test"):
            wait(lambda: last(host), 30, f"kein Bericht von {host}")
        h = objects("hosts", filter="host.vars.agent_id")
        self.assertEqual(h["deb1.firma.test"]["vars"]["os_name"], "debian")
        self.assertEqual(h["ubuntu-vm"]["vars"]["pve_typ"], "vm")  # erkannt an der MAC-Adresse, kein zweiter Host
        self.assertNotIn("ubu1.firma.test", objects("hosts"))
        self.assertEqual(h["deb1.firma.test"]["state"], 0)
        self.assertIn("agenten", h["deb1.firma.test"]["groups"])
        for s in ("cpu", "arbeitsspeicher", "dienste", "neustart"):
            self.assertEqual(service("deb1.firma.test", s)["state_type"], 1, s)

        # Eigene Grenzwerte aus agenten.conf wirken: Hier warnt jede Platte ab 0 %
        self.assertEqual(service("deb1.firma.test", "platte-daten")["state"], 1)

    def test_2_agent_before_proxmox(self):
        self.c.guest(202, "rocky-vm", "pve-b", net0=f"virtio={MACS['rocky1'].upper()},bridge=vmbr0")
        sync()
        h = objects("hosts")
        self.assertNotIn("rocky-vm", h)
        self.assertEqual((h["rocky1.firma.test"]["vars"]["pve_id"], h["rocky1.firma.test"]["display_name"]), ("202", "rocky-vm"))
        self.assertIn("rocky1.firma.test!proxmox-pve-b", objects("dependencies"))

    def test_3_failover(self):
        sh("docker", "stop", "-t", "2", "mon1-caddy-1")
        try:
            before = last("deb1.firma.test")
            kill("deb1")
            run("deb1")
            wait(lambda: last("deb1.firma.test") > before, 30, "kein Bericht über den zweiten Knoten")
        finally:
            sh("docker", "start", "mon1-caddy-1")

    def test_4_security(self):
        good = token(node="mon2")
        start("neu", "debian:12", "02:00:00:00:00:09", "deb1.firma.test")
        parts = good.split(".")
        for bad, text in ((".".join([*parts[:2], "0" * 64, parts[3]]), "Ungültiges Token"),
                          (".".join([str(int(parts[0]) + 9999), *parts[1:]]), "Ungültiges Token"),
                          (token("-1"), "abgelaufen"),
                          (".".join([*parts[:3], "0" * 64]), "gehört nicht zu diesem Token"),
                          (good, "schon registriert")):
            self.assertIn(text, enroll("neu", bad, ok=False))
        # Ohne Zertifikat hilft auch ein selbst gesetzter Header nicht
        victim = objects("hosts", host="deb1.firma.test")["deb1.firma.test"]["vars"]["agent_id"]
        ca = D / "agent-tls/ca.crt"
        r = sh("curl", "-sS", "--noproxy", "*", "--cacert", str(ca), "--resolve", "agent-gateway:8444:10.99.0.11", "-H",
               f"X-Agent-Subject: CN={victim}", "-H", "Content-Type: application/json", "-d", '{"csr": ""}', "-w", " %{http_code}",
               "https://agent-gateway:8444/agent/v1/renew")
        self.assertTrue(r.endswith(" 401"), r)
        # Neu installierter Rechner ersetzt den alten, dessen Zertifikat danach nichts mehr gilt
        self.assertIn("Registriert als \"deb1.firma.test\"", enroll("neu", token("--ersetzen", "deb1.firma.test"), ok=False))
        time.sleep(6)
        kill("deb1")
        run("deb1")
        wait(lambda: "nicht mehr registriert" in sh("docker", "exec", "ag-deb1", "cat", "/log"), 90, "alter Agent nicht gesperrt")
        before = last("deb1.firma.test")
        run("neu")
        wait(lambda: last("deb1.firma.test") > before, 30, "neuer Agent meldet nicht")

    def test_5_silence(self):
        kill("neu")
        wait(lambda: service("deb1.firma.test", "agent")["state"] == 2, 130, "Schweigen nicht bemerkt")
        self.assertEqual(objects("hosts", host="deb1.firma.test")["deb1.firma.test"]["state"], 1)


if __name__ == "__main__":
    unittest.main()
