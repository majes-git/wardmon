"""Erzeugt ein synthetisches Testnetz für Icinga 2 (Dummy-Checks, kein Netzwerkverkehr)."""
import argparse
import random

p = argparse.ArgumentParser()
p.add_argument("--hosts", type=int, default=1000)
p.add_argument("--services", type=int, default=10, help="Services pro Host")
p.add_argument("--alarme", action="store_true", help="auch für die simulierten Probleme alarmieren")
a = p.parse_args()
rnd = random.Random(42)

SITES = {"hq": "HQ", "rz": "Rechenzentrum"}
DEAD_SERVER = "pve-rz-07"  # Proxmox-Server ausgefallen, alle VMs darauf sind mit weg
SWITCHES = {"hq": 2, "rz": 4}
SERVERS = {"hq": 8, "rz": 50}
CHECKS = ["ssh", "https", "disk", "load", "memory", "updates", "certificate", "ntp", "backup", "processes"]
DOCKER = ["ssh", "disk", "load", "memory", "updates", "docker-daemon", "container-proxy", "container-app", "container-db",
          "image-updates"]
TEXT = {
    0: "OK - alles in Ordnung", 1: "WARNING - Schwellwert überschritten",
    2: "CRITICAL - Dienst antwortet nicht", 3: "UNKNOWN - keine Daten",
}
SPECIAL = {("certificate", 1): "WARNING - Zertifikat läuft in 9 Tagen ab",
           ("updates", 2): "CRITICAL - 14 Sicherheitsupdates fehlen",
           ("disk", 1): "WARNING - / zu 91 % belegt",
           ("backup", 2): "CRITICAL - letztes Backup vor 52 Stunden"}

print(f'''template Host "t-host" {{
  vars.alarme = {str(a.alarme).lower()}
  check_command = "dummy"
  check_interval = 1m
  retry_interval = 15s
  max_check_attempts = 2
}}
template Service "t-service" {{
  check_command = "dummy"
  check_interval = 1m
  retry_interval = 15s
  max_check_attempts = 2
}}
apply Dependency "parent" to Host {{
  parent_host_name = host.vars.parent
  disable_checks = false
  disable_notifications = true
  assign where host.vars.parent
}}''')
for s, title in SITES.items():
    print(f'object HostGroup "{s}" {{ display_name = "{title}" }}')


def host(name, addr, site, parent, down, text):
    par = f'vars.parent = "{parent}"' if parent else ""
    print(f'object Host "{name}" {{\n  import "t-host"\n  address = "{addr}"\n  groups = [ "{site}" ]\n  {par}\n'
          f'  vars.dummy_state = {2 if down else 0}\n  vars.dummy_text = "{text}"\n}}')


UP, DOWN = "PING OK - RTA = 0.8 ms", "PING CRITICAL - Packet loss = 100%"
hosts = []


def add(name, addr, site, parent, down=False):
    host(name, addr, site, parent, down, DOWN if down else UP)
    hosts.append((name, down))


# HQ-Firewall -> WAN-Router RZ -> RZ-Firewall -> Switche -> Server
add("fw-hq", "10.0.0.1", "hq", "")
add("router-rz", "10.1.0.1", "rz", "fw-hq")
add("fw-rz", "10.1.0.2", "rz", "router-rz")
hypervisors = []
for i, s in enumerate(SITES):
    for n in range(1, SWITCHES[s] + 1):
        add(f"sw-{s}-{n:02d}", f"10.{i}.0.{10 + n}", s, f"fw-{s}")
    for n in range(1, SERVERS[s] + 1):
        name = f"pve-{s}-{n:02d}"
        add(name, f"10.{i}.0.{50 + n}", s, f"sw-{s}-{n % SWITCHES[s] + 1:02d}", name == DEAD_SERVER)
        hypervisors.append((name, s, i))
for n in range(1, 7):
    add(f"metal-hq-{n:02d}", f"10.0.0.{150 + n}", "hq", f"sw-hq-{n % 2 + 1:02d}")
# Restliche Hosts sind VMs, jede dritte davon ein Docker-Host
for k in range(a.hosts - len(hosts)):
    pve, s, i = hypervisors[k % len(hypervisors)]
    kind = "docker" if k % 3 == 0 else rnd.choice(["web", "db", "app", "mail"])
    add(f"{kind}-{s}-{k:04d}", f"10.{i}.{k // 250 + 1}.{k % 250 + 1}", s, pve,
        pve == DEAD_SERVER or rnd.random() < 0.004)
for nm, down in hosts:
    checks = DOCKER if nm.startswith("docker-") else CHECKS
    for j in range(a.services):
        c = checks[j % len(checks)] + ("" if j < len(checks) else f"-{j // len(checks)}")
        st = 2 if down else rnd.choices([0, 1, 2, 3], [98.8, .6, .4, .2])[0]
        t = SPECIAL.get((checks[j % len(checks)], st), TEXT[st])
        print(f'object Service "{c}" {{\n  import "t-service"\n  host_name = "{nm}"\n'
              f'  vars.dummy_state = {st}\n  vars.dummy_text = "{t}|wert={rnd.randint(1, 99)}"\n}}')

# Passive Hosts, deren Status die Tests über die API setzen
print("""object ApiUser "test" {
  password = "nur-fuer-tests"
  permissions = [ "actions/process-check-result" ]
}
template Host "passiv" {
  check_command = "passive"
  enable_active_checks = false
  max_check_attempts = 1
}
object Host "t-server" { import "passiv" }
object Host "t-vm" {
  import "passiv"
  vars.parent = "t-server"
}
object Service "t-dienst" {
  host_name = "t-server"
  check_command = "passive"
  enable_active_checks = false
  max_check_attempts = 1
}""")
