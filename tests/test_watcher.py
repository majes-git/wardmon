"""Wächter gegen das Testnetz: DOMAIN=monitoring.test testenv/run.sh --alarme, dann python tests/test_watcher.py <ca.pem>

Schaltet Container der Testknoten ab und wieder ein und prüft, was beim Test-Empfänger ankommt.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

T = Path(os.environ.get("TEST_DIR", "/tmp/wardmon-test"))
W = T / "hq" / "deploy" / "waechter"
REF = os.environ["REFERENCE"]  # host:port, das auch bei Ausfall beider Knoten antwortet


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def got():
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open("http://127.0.0.1:9000/") as r:
        return json.load(r)


def expect(since, to, *words, timeout=45, absent=False):
    end = time.time() + timeout
    while time.time() < end:
        for m in got()[since:]:
            text = f"{m['title']}\n{m['body']}"
            if m["to"].startswith(to) and all(w in text for w in words):
                assert not absent, f"unerwartet: {m}"
                return m
        time.sleep(1)
    assert absent, f"fehlt: {to} {words}\n" + "\n".join(str(m) for m in got()[since:])


def containers(action, *names):
    sh("docker", action, *(["-t", "2"] if action == "stop" else []), *names)


def ok(text, start):
    print(f"OK  {text} ({time.time() - start:.0f} s)", flush=True)


def setup():
    shutil.rmtree(T / "hq", ignore_errors=True)
    shutil.copytree("deploy", T / "hq" / "deploy")
    sh("./waechter-paket.sh", "10.99.0.11", "10.99.0.12", cwd=T / "mon1" / "deploy")
    (W / "mail.env").write_text(f"SMTP_HOST=sink\nSMTP_PORT=2525\nSMTP_TLS=none\nSMTP_FROM=w@example.com\n"
                                f"CHECK_INTERVAL=3\nFAILS=2\nREFERENCES={REF}\n")
    (W / "compose.override.yml").write_text(
        "services:\n  waechter: {container_name: hq-waechter, networks: [montest], extra_hosts: ['monitoring.test:10.99.0.11']}\n"
        "networks: {montest: {external: true}}\n")
    env = {**os.environ, "COMPOSE_PROJECT_NAME": "hq"}
    env.pop("COMPOSE_FILE", None)
    tar = next((T / "mon1/deploy/secrets").glob("waechter-*.tar"))
    folder = W / "instanzen" / tar.stem.removeprefix("waechter-")
    folder.mkdir(parents=True)
    shutil.copy(sys.argv[1], folder / "ca.pem")
    sh("./hinzufuegen.sh", str(tar), cwd=W, env=env)
    return folder


folder = setup()
both = [f"mon{i}-{c}-1" for i in (1, 2) for c in ("icinga2", "ui", "caddy")]
time.sleep(12)
state = json.loads((W / "state" / f"{folder.name}.json").read_text())
assert not state["open"] and set(state["contacts"]) == {"max", "gast"} and state["stages"], state
print("OK  Normalbetrieb ohne Alarm, Kontakte übernommen", flush=True)

t, n = time.time(), len(got())
containers("stop", "mon2-ui-1")
expect(n, "max", "Störung", "Web-UI auf mon2 läuft nicht")
page = sh("curl", "-sS", "--noproxy", "*", "--cacert", sys.argv[1], "--resolve", f"{folder.name}:443:10.99.0.12", "-o",
          "/dev/null", "-w", "%{http_code}", f"https://{folder.name}/login")
assert page == "200", page
containers("start", "mon2-ui-1")
expect(n, "max", "Behoben", "mon2")
ok("Web-UI eines Knotens aus: andere übernimmt, Störung gemeldet und aufgehoben", t)

t, n = time.time(), len(got())
containers("stop", "mon1-icinga2-1")
expect(n, "max", "Icinga auf mon1 antwortet nicht")
containers("start", "mon1-icinga2-1")
expect(n, "max", "Behoben", "Icinga auf mon1")
ok("Ein Icinga-Master aus: Störung gemeldet und aufgehoben", t)

t, n = time.time(), len(got())
# Zweiter Wächter an einem Standort ohne Internet: darf nichts melden
off = W.parent / "offline"
shutil.copytree(W / "state", off)
sh("chown", "-R", "65534:65534", str(off))
sh("docker", "run", "-d", "--rm", "--name", "hq-offline", "--network", "montest", "--env-file", str(W / "mail.env"), "-e",
   "REFERENCES=127.0.0.1:1", "-e", "SMTP_FROM=offline@example.com", "-v", f"{W}/instanzen:/instanzen:ro", "-v",
   f"{off}:/state", "wardmon:0.7", "python", "-m", "app.watcher")
containers("stop", *both)
expect(n, "max", "ist ausgefallen", "nichts mehr überwacht")
sh("docker", "restart", "-t", "2", "hq-waechter")
expect(n, "gast", "ist ausgefallen")
time.sleep(8)
assert sum("ist ausgefallen" in m["title"] and m["to"].startswith("max") for m in got()[n:]) == 1, got()[n:]
offline = subprocess.run(["docker", "logs", "hq-offline"], capture_output=True, text=True).stderr
assert "Eigener Standort ist offline" in offline and "ausgefallen" not in offline, offline
containers("stop", "hq-offline")
ok("Beide Knoten aus: Alarm an Stufe 1, dann Stufe 2, kein Doppel nach Neustart, offline kein Fehlalarm", t)
containers("start", *both)
for who in ("max", "gast"):
    expect(n, who, "Behoben", "ausgefallen", timeout=80)
ok("Zentrale wieder da: beide Stufen entwarnt", t)

time.sleep(15)
t, n = time.time(), len(got())
containers("stop", "hq-waechter")
expect(n, "max", "waechter ist nicht erreichbar", timeout=80)
containers("start", "hq-waechter")
expect(n, "max", "Behoben", "waechter")
ok("Wächter aus: die Zentrale meldet es", t)
