"""Test der Alarmkette gegen testenv/ (gleiche Variablen wie test_e2e.py, zusätzlich ICINGA_URL und ICINGA_CA)."""
import json
import os
import re
import ssl
import subprocess
import time
import unittest

import httpx

from tests.test_e2e import URL, csrf, login

SINK = "http://localhost:9000"
ctx = ssl.create_default_context(cafile=os.environ["ICINGA_CA"])
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT


def log(since, **want):
    rows = httpx.get(SINK + "/log", trust_env=False).json()
    return [r for r in rows if r["at"] >= since and all(w in str(r.get(k)) for k, w in want.items())]


def wait(since, seconds, **want):
    end = time.time() + seconds
    while time.time() < end:
        if r := log(since, **want):
            return r
        time.sleep(.5)
    raise AssertionError(f"nicht angekommen: {want}, da ist {[(r['to'], r['title']) for r in log(since)]}")


def result(host, state, output, service=None):
    body = {"type": "Service" if service else "Host", "exit_status": state, "plugin_output": output,
            "filter": f'host.name=="{host}"' + (f' && service.name=="{service}"' if service else "")}
    r = httpx.post("https://mon1:5665/v1/actions/process-check-result", json=body, auth=("test", "nur-fuer-tests"),
                   headers={"Accept": "application/json"}, verify=ctx, trust_env=False)
    assert r.status_code == 200 and r.json()["results"], r.text


class Alerts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.op = login("max", os.environ["OP_PASSWORD"])
        keys = httpx.get(SINK + "/keys", trust_env=False).json()
        cls.sub = {"endpoint": "http://sink:9000/handy", "keys": keys}
        for h in ("t-server", "t-vm"):
            result(h, 0, "OK")
        result("t-server", 0, "OK", "t-dienst")
        time.sleep(8)

    def add(self, sub):
        return self.op.post("/alerts/devices", data={"csrf": csrf(self.op, "/alerts"), "label": "iPhone",
                                                     "subscription": json.dumps(sub)})

    def test_1_device(self):
        bad = dict(self.sub, endpoint="https://intern.example.com/x")
        self.assertEqual(self.add(bad).status_code, 400)
        self.assertEqual(self.add(self.sub).status_code, 303)
        self.assertEqual(self.add(dict(self.sub, endpoint="http://sink:9000/gone")).status_code, 303)
        t = time.time()
        r = self.op.post("/alerts/test", data={"csrf": csrf(self.op, "/alerts")})
        self.assertEqual(r.status_code, 303)
        wait(t, 5, via="push", to="handy", title="Testalarm")
        wait(t, 5, via="mail", to="max@")
        html = self.op.get("/alerts").text
        self.assertIn("/handy", html)
        self.assertNotIn("/gone", html)  # abgemeldetes Gerät wird entfernt

    def test_2_escalation_and_recovery(self):
        t = time.time()
        result("t-server", 2, "CRITICAL - Dienst weg", "t-dienst")
        first = wait(t, 20, via="push", title="t-dienst auf t-server ist kritisch")[0]
        self.assertEqual(first["path"], "/hosts/t-server/services/t-dienst")
        self.assertFalse(log(t, to="gast"))
        second = wait(t, 40, to="gast@")[0]
        self.assertGreater(second["at"] - t, 19)
        result("t-server", 0, "OK", "t-dienst")
        wait(t, 15, via="mail", to="max", title="Behoben")
        wait(t, 15, via="mail", to="gast", title="Behoben")

    def test_3_ack_stops_escalation(self):
        t = time.time()
        result("t-server", 2, "CRITICAL - wieder weg", "t-dienst")
        wait(t, 20, via="mail", to="max")
        time.sleep(11)  # die Web-UI liest alle 10 Sekunden
        path = "/hosts/t-server/services/t-dienst"
        r = self.op.post("/actions/acknowledge", data={"csrf": csrf(self.op, path), "host": "t-server",
                                                       "service": "t-dienst", "comment": "Bin dran"})
        self.assertEqual(r.status_code, 303)
        wait(t, 10, to="max", title="Bestätigt")
        time.sleep(20)
        self.assertFalse(log(t, to="gast", title="kritisch"))
        result("t-server", 0, "OK", "t-dienst")
        time.sleep(6)

    def test_4_dependency(self):
        t = time.time()
        result("t-server", 1, "PING CRITICAL")
        result("t-vm", 1, "PING CRITICAL")
        result("t-server", 2, "CRITICAL", "t-dienst")
        wait(t, 20, title="t-server ist nicht erreichbar")
        time.sleep(25)
        self.assertFalse(log(t, title="t-vm"))
        self.assertFalse(log(t, title="t-dienst"))
        for h in ("t-server", "t-vm"):
            result(h, 0, "OK")
        result("t-server", 0, "OK", "t-dienst")
        wait(t, 15, title="Behoben: t-server")

    def test_5_ui_failover(self):
        """Ist die Web-UI des alarmierenden Knotens weg, stellt die andere zu."""
        for n in (1, 2):
            with self.subTest(f"UI von mon{n} aus"):
                subprocess.run(["docker", "stop", "-t", "3", f"mon{n}-ui-1"], check=True, capture_output=True)
                try:
                    t = time.time()
                    result("t-server", 2, "CRITICAL", "t-dienst")
                    wait(t, 30, via="mail", to="max", title="kritisch")
                finally:
                    subprocess.run(["docker", "start", f"mon{n}-ui-1"], check=True, capture_output=True)
                    result("t-server", 0, "OK", "t-dienst")
                    time.sleep(8)


if __name__ == "__main__":
    unittest.main()
