"""Proxmox-Abgleich gegen testenv/fake_pve.py. Vorher: testenv/run.sh --hosts 100 --services 1"""
import os
import ssl
import subprocess
import time
import unittest
from pathlib import Path

import httpx

from testenv.fake_pve import TOKEN, Cluster

D = Path(os.environ.get("TEST_DIR", "/tmp/wardmon-test"), "mon1/deploy")
IPS = {"pve-a": "10.99.0.21", "pve-b": "10.99.0.22", "solo": "10.99.0.23"}
MANY = int(os.environ.get("MANY", 0))
ctx = ssl.create_default_context(cafile=D / "secrets/ca.crt")
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
api = httpx.Client(base_url="https://mon1:5665/v1", auth=("webui", (D / "secrets/api-password").read_text().strip()),
                   verify=ctx, trust_env=False, headers={"Accept": "application/json"}, timeout=30)


def objects(kind, **body):
    r = api.post(f"/objects/{kind}", json=body, headers={"X-HTTP-Method-Override": "GET"})
    return {o["name"]: o["attrs"] for o in r.json()["results"]} if r.status_code == 200 else {}


def hosts(quelle="rz"):
    return objects("hosts", filter="host.vars.pve_quelle==q", filter_vars={"q": quelle})


def sync(quelle="rz", times=1):
    """Stößt den Check an und wartet auf sein Ergebnis."""
    for _ in range(times):
        name = f"proxmox!{quelle}"
        before = objects("services", service=name)[name]["last_check"]
        for i in range(300):
            if i % 10 == 0:  # Direkt nach einem Check geht die Aufforderung manchmal verloren
                for m in ("mon1", "mon2"):
                    api.post(f"https://{m}:5665/v1/actions/reschedule-check",
                             json={"type": "Service", "service": name, "force": True})
            s = objects("services", service=name)[name]
            if s["last_check"] > before:
                break
            time.sleep(.3)
        else:
            raise AssertionError("Abgleich lief nicht")
    return int(s["state"]), s["last_check_result"]["output"]


def mails(since):
    return [m["title"] for m in httpx.get("http://127.0.0.1:9000/", trust_env=False).json()
            if m["at"] >= since and m["to"].startswith("max")]


def abgleich(method, host, body):
    """Zugriff mit den Rechten des Abgleichs."""
    return httpx.request(method, f"https://mon1:5665/v1/objects/hosts/{host}", json=body, verify=ctx, trust_env=False,
                         auth=("abgleich", (D / "secrets-abgleich/abgleich-password").read_text().strip()),
                         headers={"Accept": "application/json"})


class Proxmox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in {**hosts("rz"), **hosts("solo")}:  # Reste eines früheren Laufs
            abgleich("DELETE", name, {"cascade": True})
        for ip in IPS.values():
            subprocess.run(["ip", "addr", "replace", f"{ip}/32", "dev", "lo"], check=True)
        c = cls.c = Cluster("rz", {n: IPS[n] for n in ("pve-a", "pve-b")})
        s = cls.solo = Cluster("", {"solo": IPS["solo"]})
        c.guest(101, "web", "pve-a", ip="10.1.5.1", tags="docker;prod", uid="u1")
        c.guest(102, "db", "pve-a", type="lxc", ip="10.1.5.2")
        c.guest(103, "mail", "pve-b", onboot=1)
        c.guest(104, "vorlage", "pve-a", status="stopped", template=1)
        c.guest(105, "alt", "pve-a", status="stopped")
        c.guest(106, "geplant", "pve-b", status="stopped", onboot=1)
        c.guest(107, "privat", "pve-b", tags="monitoring-aus")
        c.guest(108, "fw-rz", "pve-b")  # Name ist im Testnetz schon vergeben
        for n in c.nodes:
            c.storages[n, "ceph"] = {"disk": 90 * 2**30, "maxdisk": 100 * 2**30, "shared": 1}
        for i in range(MANY):
            c.guest(1000 + i, f"viele-{i}", "pve-b", ip=f"10.2.{i // 250}.{i % 250 + 1}")
        q = {"rz": c, "solo": s}
        (D / "proxmox.conf").write_text("const ProxmoxQuellen = {\n" + "\n".join(
            f'"{n}" = {{ token = "{TOKEN}"\nserver = {{ '
            + ", ".join(f'"{ip}" = "{x.fingerprints[k]}"' for k, ip in x.nodes.items()) + " } }" for n, x in q.items())
            + "\n}\n")
        cls.configure()

    @staticmethod
    def configure():
        env = {**os.environ, "COMPOSE_PROJECT_NAME": "mon1", "COMPOSE_FILE": "compose.yml:compose.test.yml"}
        r = subprocess.run(["./uebernehmen.sh"], cwd=D, env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        for _ in range(60):
            try:
                if objects("hosts", host="proxmox"):
                    break
            except httpx.TransportError:
                pass
            time.sleep(1)
        time.sleep(5)

    def test_1_create(self):
        start = time.time()
        state, out = sync(times=2)
        print(f"\n{out} ({time.time() - start:.0f} s)")
        self.assertEqual(state, 0, out)
        self.solo.guest(101, "web", "solo")
        sync("solo")
        h = hosts()
        named = {n for n in h if not n.startswith("viele-")}
        self.assertEqual(named, {"pve-a", "pve-b", "web", "db", "mail", "geplant", "fw-rz-rz"})
        self.assertEqual(h["web"]["address"], "10.1.5.1")
        self.assertEqual(h["db"]["address"], "10.1.5.2")
        self.assertEqual(h["web"]["vars"]["pve_tags"], ["docker", "prod"])
        self.assertIn("proxmox-rz", h["web"]["groups"])
        self.assertEqual((h["web"]["state"], h["geplant"]["state"]), (0, 1))
        self.assertEqual(set(hosts("solo")), {"solo", "web-solo"})
        s = objects("services", filter="service.vars.pve_quelle==q", filter_vars={"q": "rz"})
        self.assertEqual(set(s), {"proxmox!speicher-rz-ceph"} | {
            f"pve-{x}!{y}" for x in "ab" for y in ("arbeitsspeicher", "systemplatte", "speicher-local")})
        self.assertEqual(s["proxmox!speicher-rz-ceph"]["state"], 1)
        # Der zweite Master kennt dieselben Objekte
        r = httpx.get("https://mon2:5665/v1/objects/hosts/web", auth=api.auth, verify=ctx, trust_env=False)
        self.assertEqual(r.status_code, 200)
        # Zugangsdaten sind über die API nicht lesbar
        for kind in ("services", "hosts", "checkcommands"):
            self.assertNotIn("geheim", api.get(f"/objects/{kind}").text)

    def test_2_migration_and_changes(self):
        self.assertEqual({d["parent_host_name"] for n, d in objects("dependencies").items() if n.startswith("web!prox")},
                         {"pve-a"})
        self.c.guests[101].update(node="pve-b", name="web-neu")
        self.c.guests[102]["tags"] = "monitoring-aus"
        sync()
        self.assertEqual({d["parent_host_name"] for n, d in objects("dependencies").items() if n.startswith("web!prox")},
                         {"pve-b"})
        h = hosts()
        self.assertEqual(h["web"]["display_name"], "web-neu")
        self.assertNotIn("db", h)
        self.c.guests[101].update(node="pve-a")
        sync()

    def test_3_vm_states(self):
        self.c.guests[103].update(status="stopped", lock="backup")
        sync()
        self.assertEqual(hosts()["mail"]["state"], 0)
        del self.c.guests[103]["lock"]
        sync()
        self.assertEqual(hosts()["mail"]["state"], 1)
        self.c.guests[103]["status"] = "unknown"
        state, out = sync()
        self.assertEqual((state, "ohne Status" in out, hosts()["mail"]["display_name"]), (1, True, "mail"))
        self.c.guests[103]["status"] = "running"
        self.assertEqual(sync()[0], 0)
        self.assertEqual(hosts()["mail"]["state"], 0)

    def test_4_node_down_alarms_once(self):
        t = time.time()
        self.c.stop("pve-a")
        state, out = sync(times=4)
        self.assertIn("10.99.0.21 ist nicht erreichbar", out)
        h = hosts()
        self.assertEqual((h["pve-a"]["state"], h["web"]["state"], h["web"]["last_reachable"]), (1, 1, False))
        self.assertEqual(h["mail"]["state"], 0)
        time.sleep(12)
        got = mails(t)
        self.assertEqual([m for m in got if "pve-a" in m or "web" in m], ["[Wardmon] pve-a ist nicht erreichbar"], got)
        self.c.start("pve-a")
        sync(times=2)
        self.assertEqual(hosts()["web"]["state"], 0)

    def test_5_standalone_down(self):
        t = time.time()
        self.solo.stop("solo")
        state, out = sync("solo", 4)
        self.assertEqual(state, 1, out)
        h = hosts("solo")
        self.assertEqual((h["solo"]["state"], h["web-solo"]["state"], h["web-solo"]["last_reachable"]), (1, 1, False))
        time.sleep(12)
        got = [m for m in mails(t) if "solo" in m or "web-solo" in m]
        self.assertEqual(got, ["[Wardmon] solo ist nicht erreichbar"])
        self.solo.start("solo")
        self.assertEqual(sync("solo")[0], 0)

    def test_6_untrusted_answers_change_nothing(self):
        before = {n: (a["state"], a["vars"]) for n, a in hosts().items()}
        self.c.permitted = False
        state, out = sync()
        self.assertEqual(state, 2)
        self.assertIn("PVEAuditor", out)
        self.c.permitted, self.c.quorate = True, False
        state, out = sync()
        self.assertEqual((state, "Quorum" in out), (2, True), out)
        self.c.quorate = True
        tls, self.c.tls = self.c.tls, {n: self.solo.tls["solo"] for n in self.c.tls}
        for n in self.c.nodes:
            self.c.stop(n)
            self.c.start(n)
        state, out = sync()
        self.assertEqual((state, "Fingerabdruck" in out), (2, True), out)
        self.c.tls = tls
        for n in self.c.nodes:
            self.c.stop(n)
            self.c.start(n)
        self.assertEqual({n: (a["state"], a["vars"]) for n, a in hosts().items()}, before)
        self.assertEqual(sync()[0], 0)

    def test_7_removal(self):
        del self.c.guests[108]
        self.c.guests[101]["uid"] = "u2"  # VMID wurde neu vergeben
        self.c.guests[101]["name"] = "shop"
        sync()
        h = hosts()
        self.assertNotIn("web", h)
        self.assertIn("shop", h)
        self.assertEqual(h["fw-rz-rz"]["state"], 0)
        self.assertIn("In Proxmox gelöscht", h["fw-rz-rz"]["last_check_result"]["output"])
        r = abgleich("POST", "fw-rz-rz", {"attrs": {"vars.pve_fehlt_seit": time.time() - 90000}})
        self.assertEqual(r.status_code, 200, r.text)
        sync()
        self.assertNotIn("fw-rz-rz", hosts())
        # Der Abgleich darf fremde Hosts weder ändern noch löschen
        r = abgleich("DELETE", "fw-rz", {"cascade": True})
        self.assertGreaterEqual(r.status_code, 400)
        self.assertTrue(objects("hosts", host="fw-rz"))

    def test_8_removed_source(self):
        """Eine Quelle aus proxmox.conf zu nehmen räumt ihre Hosts weg, die der anderen bleiben."""
        rows = (D / "proxmox.conf").read_text().split('"solo" =')
        (D / "proxmox.conf").write_text(rows[0] + "}\n")
        self.configure()
        self.assertFalse(hosts("solo"))
        self.assertTrue(hosts("rz"))
        (D / "proxmox.conf").write_text("const ProxmoxQuellen = {}\n")
        self.configure()
        self.assertFalse(hosts("rz"))
        self.assertFalse(objects("services", filter="service.vars.pve_quelle"))


if __name__ == "__main__":
    unittest.main()
