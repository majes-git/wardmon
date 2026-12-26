"""End-to-End-Test gegen eine laufende UI mit dem Testnetz aus testenv/.

UI_URL, UI_CA (CA-Datei bei HTTPS), OP_PASSWORD (Benutzer max), RO_PASSWORD (Benutzer gast) und API_TOKEN müssen gesetzt sein.
"""
import os
import re
import ssl
import unittest

import httpx

URL = os.environ["UI_URL"]
TLS = ssl.create_default_context(cafile=os.environ.get("UI_CA"))


def login(name, password):
    c = httpx.Client(base_url=URL, trust_env=False, verify=TLS, timeout=30)
    r = c.post("/login", data={"name": name, "password": password})
    assert r.status_code == 303, r.status_code
    return c


def csrf(c, path):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text)[1]


class E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.op, cls.ro = login("max", os.environ["OP_PASSWORD"]), login("gast", os.environ["RO_PASSWORD"])
        cls.api = httpx.Client(base_url=URL + "/api/v1", trust_env=False, verify=TLS, timeout=30,
                               headers={"Authorization": "Bearer " + os.environ["API_TOKEN"]})

    def problems(self, view="open"):
        return self.api.get("/problems", params={"view": view}).json()

    def test_access(self):
        anon = httpx.Client(base_url=URL, trust_env=False, verify=TLS)
        self.assertEqual(anon.get("/").status_code, 303)
        self.assertEqual(anon.get("/api/v1/status").status_code, 401)
        self.assertEqual(anon.post("/login", data={"name": "max", "password": "falsch"}).status_code, 401)
        self.assertEqual(self.op.get("/hosts/gibtsnicht").status_code, 404)

    def test_pages(self):
        for p in ("/", "/problems", "/problems?view=suppressed", "/hosts?group=rz&page=2", "/services?state=critical",
                  "/downtimes", "/hosts/fw-hq", "/hosts/fw-hq/services/disk"):
            with self.subTest(p):
                self.assertEqual(self.op.get(p).status_code, 200)

    def test_dependency(self):
        """Der Ausfall eines Proxmox-Servers erzeugt genau ein offenes Problem, nicht eins pro VM."""
        open_, sup = self.problems(), self.problems("suppressed")
        self.assertIn("pve-rz-07", [i["host"] for i in open_ if not i["service"]])
        vms = {i["host"] for i in sup if not i["service"]}
        self.assertGreater(len(vms), 5)
        self.assertFalse(vms & {i["host"] for i in open_})
        self.assertFalse([i for i in open_ if i["host"] == "pve-rz-07" and i["service"]])

    def test_ack_and_permissions(self):
        p = next(i for i in self.problems() if i["service"])
        path = f"/hosts/{p['host']}/services/{p['service']}"
        data = {"host": p["host"], "service": p["service"], "comment": "Test <b>x</b>"}
        self.assertEqual(self.op.post("/actions/acknowledge", data=data).status_code, 403)  # ohne CSRF
        ro = dict(data, csrf="x")
        self.assertEqual(self.ro.post("/actions/acknowledge", data=ro).status_code, 403)
        data["csrf"] = csrf(self.op, path)
        self.assertEqual(self.op.post("/actions/acknowledge", data=data).status_code, 303)
        key = (p["host"], p["service"])
        self.assertIn(key, [(i["host"], i["service"]) for i in self.problems("handled")])
        html = self.op.get(path).text
        self.assertIn("Test &lt;b&gt;x&lt;/b&gt;", html)
        self.assertEqual(self.op.post("/actions/unacknowledge", data=data).status_code, 303)
        self.assertIn(key, [(i["host"], i["service"]) for i in self.problems()])

    def test_downtime(self):
        host = "pve-hq-02"
        data = {"host": host, "comment": "Kernel-Update", "minutes": 60, "children": "true",
                "csrf": csrf(self.op, f"/hosts/{host}")}
        self.assertEqual(self.op.post("/actions/downtime", data=data).status_code, 303)
        down = [i for i in self.api.get("/hosts", params={"limit": 5000}).json()["results"] if i["in_downtime"]]
        self.assertIn(host, [i["host"] for i in down])
        self.assertGreater(len(down), 5)
        page = self.op.get("/downtimes").text
        self.assertIn("Kernel-Update", page)
        self.assertIn("abhängiger Hosts", page)
        self.assertEqual(page.count("Kernel-Update"), 1)
        for name in re.findall(r'name="name" value="([^"]+)"', page):
            self.assertTrue(name.startswith(host + "!"))
            r = self.op.post("/actions/remove-downtime", data={"name": name, "csrf": data["csrf"]})
            self.assertEqual(r.status_code, 303)
        left = [i["host"] for i in self.api.get("/hosts", params={"limit": 5000}).json()["results"] if i["in_downtime"]]
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
