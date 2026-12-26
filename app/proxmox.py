"""Abgleich mit Proxmox VE: legt Server, VMs und Container als Hosts in Icinga an und meldet deren Zustand.

Eigener Dienst mit eigenem API-Benutzer, von außen nicht erreichbar. Icinga ruft ihn je Quelle einmal pro Minute als
Check auf. So läuft der Abgleich immer nur auf einem Master, und der andere übernimmt ihn bei einem Ausfall.
"""
import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
import time
from collections import defaultdict
from contextlib import asynccontextmanager

import urllib3
from fastapi import FastAPI, Form, Request
from fastapi.responses import PlainTextResponse

from .config import _secret
from .icinga import Icinga, IcingaError

log = logging.getLogger("proxmox")
BUDGET = 40  # Sekunden für neue Objekte je Lauf, der Rest folgt beim nächsten
KEEP = 24 * 3600  # so lange bleibt der Host einer gelöschten VM
IGNORE_TAG = "monitoring-aus"
ADDRESS_EVERY, ONBOOT_EVERY = 1800, 600
OK, WARNING, CRITICAL, UNKNOWN = range(4)
LIMITS = {"memory": (90, 97), "disk": (85, 95)}


class PveError(Exception):
    pass


class PveDown(PveError):
    """Es kam keine TCP-Verbindung zustande."""


class Pve:
    """Ein Proxmox-Server, angesprochen mit einem API-Token (Rolle PVEAuditor)."""

    def __init__(self, address: str, fingerprint: str, token: str):
        host, _, port = address.rpartition(":") if address.count(":") == 1 or "]:" in address else (address, "", "")
        self.host = host.strip("[]")
        # Mit Fingerabdruck gilt genau dieses Zertifikat, sonst muss es von einer bekannten CA stammen.
        tls = {"cert_reqs": "CERT_NONE", "assert_fingerprint": fingerprint} if fingerprint else {}
        self.pool = urllib3.HTTPSConnectionPool(
            self.host, int(port or 8006), maxsize=8, retries=False, timeout=urllib3.Timeout(connect=4, read=15),
            headers={"Authorization": f"PVEAPIToken={token}"}, **tls)

    def _get(self, path: str):
        try:
            r = self.pool.request("GET", f"/api2/json{path}")
        except (urllib3.exceptions.NewConnectionError, urllib3.exceptions.ConnectTimeoutError) as e:
            raise PveDown(f"{self.host} ist nicht erreichbar") from e
        except urllib3.exceptions.SSLError as e:
            raise PveError(f"{self.host}: Zertifikat passt nicht zum Fingerabdruck oder ist nicht vertrauenswürdig") from e
        except urllib3.exceptions.HTTPError as e:
            raise PveError(f"{self.host} antwortet nicht richtig ({type(e).__name__})") from e
        if r.status in (401, 403):
            raise PveError(f"{self.host} lehnt das Token ab (HTTP {r.status}), es braucht die Rolle PVEAuditor auf /")
        if r.status != 200:
            raise PveError(f"{self.host} antwortet mit HTTP {r.status}")
        try:
            return json.loads(r.data)["data"]
        except (ValueError, KeyError) as e:
            raise PveError(f"{self.host} liefert keine gültige Antwort") from e

    async def get(self, path: str):
        return await asyncio.to_thread(self._get, path)

    async def status(self) -> list[dict]:
        try:
            return await self.get("/cluster/status")
        except PveDown:
            await asyncio.sleep(3)
            return await self.get("/cluster/status")


def first_address(interfaces) -> str:
    """Erste brauchbare Adresse aus den Angaben des Guest-Agents oder eines Containers, IPv4 bevorzugt."""
    found = []
    for i in interfaces or []:
        name = i.get("name", "")
        if name == "lo" or name.startswith(("docker", "br-", "veth", "virbr", "cni", "flannel")):
            continue
        for a in i.get("ip-addresses") or [{"ip-address": i.get(k, "")} for k in ("inet", "inet6")]:
            try:
                ip = ipaddress.ip_address(str(a.get("ip-address", "")).partition("/")[0])
            except ValueError:
                continue
            if not (ip.is_loopback or ip.is_link_local):
                found.append(ip)
    return str(min(found, key=lambda ip: ip.version)) if found else ""


def usage(kind: str, title: str, used: float, total: float) -> tuple[int, str, list[str]]:
    warn, crit = LIMITS[kind]
    p = 100 * used / total
    state = CRITICAL if p >= crit else WARNING if p >= warn else OK
    return state, f"{title} zu {p:.0f} % belegt ({used / 2**30:.0f} von {total / 2**30:.0f} GiB)", \
        [f"belegt={p:.1f}%;{warn};{crit};0;100"]


class Sync:
    """Gleicht eine Quelle ab, also einen Cluster oder einen einzelnen Server."""

    def __init__(self, name: str, icinga: Icinga):
        self.name, self.icinga = name, icinga
        self.lock = asyncio.Lock()
        self.asked: dict[tuple[str, str], tuple[float, object]] = {}

    async def run(self, servers: dict[str, str], token: str) -> tuple[int, str]:
        async with self.lock:
            return await self._run([Pve(a, f, token) for a, f in servers.items()])

    async def _run(self, servers: list[Pve]) -> tuple[int, str]:
        start = time.monotonic()
        answers = await asyncio.gather(*(s.status() for s in servers), return_exceptions=True)
        for a in answers:
            if isinstance(a, BaseException) and not isinstance(a, PveError):
                raise a
        known = {(h["attrs"]["vars"]["pve_typ"], h["attrs"]["vars"]["pve_id"]): {"name": h["name"], **h["attrs"]}
                 for h in await self.icinga.objects("hosts", ["display_name", "address", "vars"],
                                                    filter="host.vars.pve_quelle==q", filter_vars={"q": self.name})}
        good = [(s, a) for s, a in zip(servers, answers) if isinstance(a, list) and self.quorate(a)]
        errors = [str(a) for a in answers if isinstance(a, PveError)]
        if not good:
            return await self.offline(servers, answers, known, errors)

        pve, status = good[0]
        local = {n["name"]: s.host for s, a in good for n in a if n["type"] == "node" and n.get("local")}
        nodes = {n["name"]: {"online": bool(n.get("online")), "address": local.get(n["name"]) or n.get("ip", "")}
                 for n in status if n["type"] == "node"}
        resources = await pve.get("/cluster/resources")
        guests = {str(g["vmid"]): g for g in resources if g["type"] in ("qemu", "lxc") and not g.get("template")}

        # Fehlen plötzlich viele VMs, ist eher das Token beschnitten als alles gelöscht.
        old = [i for t, i in known if t == "vm" and not known[t, i]["vars"].get("pve_fehlt_seit")]
        gone = [i for i in old if i not in guests]
        if len(gone) >= 3 and len(gone) * 2 > len(old):
            return CRITICAL, f"{len(gone)} von {len(old)} bekannten VMs fehlen auf einmal. Hat das Token noch die " \
                             "Rolle PVEAuditor auf /? Es wurde nichts geändert."

        notes = await self.apply(pve, nodes, guests, known, start)
        results = self.node_results(nodes, resources) + self.guest_results(nodes, guests, known)
        await self.services(known, results)
        await self.submit(results)
        silent = sum(g["status"] == "unknown" and nodes.get(g["node"], {}).get("online", False) for g in guests.values())
        if silent:
            notes.append(f"{silent} VMs ohne Status (läuft pvestatd auf dem Server?)")
        text = f"{len(nodes)} Server, {len(guests)} VMs und Container"
        return WARNING if errors or silent else OK, "; ".join([text, *notes, *errors])

    @staticmethod
    def quorate(status: list[dict]) -> bool:
        """Ein Server ohne Mehrheit im Cluster hält alle anderen für ausgefallen, ihm ist nicht zu trauen."""
        return all(e.get("quorate") for e in status if e["type"] == "cluster")

    async def offline(self, servers, answers, known, errors) -> tuple[int, str]:
        """Kein Server liefert Daten: nur die wirklich unerreichbaren als ausgefallen melden."""
        down = {s.host for s, a in zip(servers, answers) if isinstance(a, PveDown)}
        nodes = {i: h for (t, i), h in known.items() if t == "server" and h["address"] in down}
        results = [("server", i, None, CRITICAL, "Der Server ist nicht erreichbar", []) for i in nodes]
        results += [("vm", i, None, CRITICAL, f"Der Server {h['vars']['pve_server']} ist ausgefallen", [])
                    for (t, i), h in known.items() if t == "vm" and h["vars"]["pve_server"] in nodes
                    and not h["vars"].get("pve_fehlt_seit")]
        self.hosts = {k: h["name"] for k, h in known.items()}
        await self.submit(results)
        if any(isinstance(a, list) for a in answers):
            errors.append("Der Cluster hat keine Mehrheit (Quorum)")
        # Ist jeder Ausfall schon als Host gemeldet, braucht es hier keinen zweiten Alarm.
        covered = nodes and len(down) == len(servers)
        return WARNING if covered else CRITICAL, "; ".join(errors)

    # --- Objekte -------------------------------------------------------------------------------------------------
    async def apply(self, pve: Pve, nodes: dict, guests: dict, known: dict, start: float) -> list[str]:
        """Legt Hosts und Abhängigkeiten an, ändert sie oder räumt sie weg."""
        self.hosts = {k: h["name"] for k, h in known.items()}
        wanted = {}
        for n, v in nodes.items():
            wanted["server", n] = {"display_name": n, "address": v["address"], "vars": {}}
        for i, g in guests.items():
            key = ("vm", i)
            tags = [t for t in (g.get("tags") or "").replace(",", ";").split(";") if t]
            if IGNORE_TAG in tags:
                continue
            if key not in known and g["status"] != "running" and not await self.onboot(pve, g):
                continue  # Ausgeschaltet und nicht für den Autostart vorgesehen
            old = known.get(key)
            if old and g.get("uid") and old["vars"].get("pve_uid", g["uid"]) != g["uid"]:
                await self.icinga.delete("hosts", old["name"])  # Die VMID gehört jetzt einer anderen VM
                del known[key], self.hosts[key]
                old = None
            # Ohne Status fehlt auch der Name, dann bleibt der bisherige.
            name = g.get("name") or (old["display_name"] if old else "")
            if not name:
                continue
            address = await self.address(pve, g) if g["status"] == "running" else ""
            macs = old["vars"].get("pve_macs") if old else None
            if not macs and time.monotonic() - start < BUDGET:
                macs = await self.macs(pve, g)
            wanted[key] = {"display_name": name, "address": address or (old["address"] if old else ""),
                           "vars": {"pve_server": g["node"], "pve_art": g["type"], "pve_tags": tags,
                                    "pve_macs": macs or [],
                                    **({"pve_uid": g["uid"]} if g.get("uid") else {})}}

        new = [k for k in wanted if k not in known]
        others = {h["name"]: h["attrs"] for h in await self.icinga.objects("hosts", ["address", "vars"])} if new else {}
        taken = {n.lower() for n in others}
        created = 0
        for key in new:
            if time.monotonic() - start > BUDGET:
                break
            (typ, ident), w = key, wanted[key]
            if name := self.with_agent(typ, w, others):
                # Der Agent hat sich vor dem Abgleich gemeldet: denselben Host weiterführen
                await self.icinga.modify("hosts", name, {
                    "display_name": w["display_name"], **{f"vars.{k}": v for k, v in w["vars"].items()},
                    "vars.pve_quelle": self.name, "vars.pve_typ": typ, "vars.pve_id": ident})
                del others[name]
                self.hosts[key] = name
                created += 1
                continue
            base = w["display_name"].replace("!", "-")
            name = next((n for n in (base, f"{base}-{self.name}", f"{base}-{self.name}-{ident}") if n.lower() not in taken),
                        None)
            if not name:
                log.error("Hostname %r ist schon vergeben, %s %s wird nicht angelegt", base, typ, ident)
                continue
            try:
                await self.icinga.create("hosts", name, [f"proxmox-{typ}"], {
                    "display_name": w["display_name"], "address": w["address"],
                    **{f"vars.{k}": v for k, v in w["vars"].items()},
                    "vars.pve_quelle": self.name, "vars.pve_typ": typ, "vars.pve_id": ident})
            except IcingaError:
                continue  # Eine andere Quelle war mit demselben Namen schneller, der nächste Lauf weicht aus
            taken.add(name.lower())
            self.hosts[key] = name
            created += 1

        removed = missing = 0
        for key, h in known.items():
            v = h["vars"]
            if w := wanted.get(key):
                change = {k: w[k] for k in ("display_name", "address") if w[k] != h[k]}
                change |= {f"vars.{k}": x for k, x in w["vars"].items() if v.get(k) != x}
                if v.get("pve_fehlt_seit"):
                    change["vars.pve_fehlt_seit"] = 0
                if change:
                    await self.icinga.modify("hosts", h["name"], change)
            elif key[1] in guests and key[0] == "vm" and IGNORE_TAG in (guests[key[1]].get("tags") or ""):
                await self.icinga.delete("hosts", h["name"])
                del self.hosts[key]
                removed += 1
            elif key[1] in guests and key[0] == "vm":
                pass  # Gerade ohne Namen, siehe oben
            elif not v.get("pve_fehlt_seit"):
                await self.icinga.modify("hosts", h["name"], {"vars.pve_fehlt_seit": time.time()})
                v["pve_fehlt_seit"] = time.time()
                missing += 1
            elif time.time() - v["pve_fehlt_seit"] > KEEP:
                await self.icinga.delete("hosts", h["name"])
                del self.hosts[key]
                removed += 1
        await self.dependencies({i: g["node"] for i, g in guests.items()})
        later = len(new) - created
        return [f"{n} {t}" for n, t in ((created, "neu angelegt"), (missing, "in Proxmox gelöscht"), (removed, "entfernt"),
                                        (later, "noch anzulegen")) if n]

    @staticmethod
    def with_agent(typ: str, wanted: dict, others: dict) -> str | None:
        for name, h in others.items():
            v = h["vars"] or {}
            if not v.get("agent_id") or v.get("pve_typ"):
                continue
            if typ == "vm" and set(wanted["vars"]["pve_macs"]) & set(v.get("agent_macs") or ()):
                return name
            if typ == "server" and name.partition(".")[0].lower() == wanted["display_name"].lower() \
                    and h["address"] == wanted["address"]:
                return name
        return None

    async def dependencies(self, node_of: dict[str, str]) -> None:
        """Jede VM hängt an dem Server, auf dem sie gerade läuft."""
        have = defaultdict(dict)
        for d in await self.icinga.objects("dependencies", ["child_host_name", "parent_host_name"],
                                           filter="dependency.vars.pve_quelle==q", filter_vars={"q": self.name}):
            have[d["attrs"]["child_host_name"]][d["attrs"]["parent_host_name"]] = d["name"]
        for (typ, ident), child in list(self.hosts.items()):
            parent = self.hosts.get(("server", node_of.get(ident, ""))) if typ == "vm" else None
            if not parent:
                continue
            if parent not in have[child]:
                await self.icinga.create("dependencies", f"{child}!proxmox-{parent}", [], {
                    "parent_host_name": parent, "child_host_name": child, "disable_notifications": True,
                    "vars.pve_quelle": self.name})
            for other, name in have[child].items():
                if other != parent:
                    await self.icinga.delete("dependencies", name)

    async def services(self, known: dict, results: list) -> None:
        """Legt fehlende Services an und entfernt die von Speichern, die es nicht mehr gibt."""
        have = {s["name"]: s["attrs"]["host_name"] for s in await self.icinga.objects(
            "services", ["host_name"], filter="service.vars.pve_quelle==q", filter_vars={"q": self.name})}
        want = {f"{self.host_of(t, i)}!{s}": s for t, i, s, *_ in results if s and self.host_of(t, i)}
        for full in want.keys() - have.keys():
            await self.icinga.create("services", full, ["proxmox-wert"], {"vars.pve_quelle": self.name})
        # Von einem ausgefallenen Server kommen keine Werte, seine Services bleiben deshalb.
        reported = {self.host_of(t, i) for t, i, s, *_ in results if s} | {"proxmox"}
        for full, host in have.items():
            if full not in want and host in reported:
                await self.icinga.delete("services", full)

    def host_of(self, typ: str, ident: str) -> str | None:
        return "proxmox" if typ == "quelle" else self.hosts.get((typ, ident))

    # --- Zustände ------------------------------------------------------------------------------------------------
    def node_results(self, nodes: dict, resources: list[dict]) -> list[tuple]:
        out, shared = [], {}
        for n, v in nodes.items():
            out.append(("server", n, None, OK if v["online"] else CRITICAL,
                        "Der Server ist online" if v["online"] else "Der Server ist offline", []))
        measured = {r["node"] for r in resources if r["type"] == "node" and r.get("maxmem")}
        for r in resources:
            if r["type"] not in ("node", "storage") or r["node"] not in measured or not nodes[r["node"]]["online"]:
                continue
            if r["type"] == "node":
                out.append(("server", r["node"], "arbeitsspeicher",
                            *usage("memory", "Arbeitsspeicher", r["mem"], r["maxmem"])))
                if r.get("maxdisk"):
                    out.append(("server", r["node"], "systemplatte",
                                *usage("disk", "Systemplatte", r["disk"], r["maxdisk"])))
                continue
            title = f"Speicher {r['storage']}"
            if r.get("status") != "available":
                value = CRITICAL, f"{title} ist auf {r['node']} nicht verfügbar", []
            elif not r.get("maxdisk"):
                value = OK, f"{title} ist verfügbar", []
            else:
                value = usage("disk", title, r["disk"], r["maxdisk"])
            if r.get("shared"):  # Gemeinsamer Speicher zählt einmal, der schlechteste Zustand gilt
                shared[r["storage"]] = max(shared.get(r["storage"], value), value, key=lambda x: x[0])
            else:
                out.append(("server", r["node"], f"speicher-{r['storage']}", *value))
        out += [("quelle", self.name, f"speicher-{self.name}-{s}", *v) for s, v in shared.items()]
        return out

    def guest_results(self, nodes: dict, guests: dict, known: dict) -> list[tuple]:
        out = []
        for i, g in guests.items():
            node, status = g["node"], g["status"]
            if not nodes.get(node, {}).get("online"):
                out.append(("vm", i, None, CRITICAL, f"Der Server {node} ist ausgefallen", []))
            elif status == "running":
                out.append(("vm", i, None, OK, f"Läuft auf {node}", []))
            elif status == "unknown" or g.get("lock"):
                continue  # Kein Status, oder gerade in Sicherung oder Migration: letzter Zustand gilt weiter
            else:
                out.append(("vm", i, None, CRITICAL, f"Ist auf {node} nicht in Betrieb (Status {status})", []))
        for (t, i), h in known.items():
            if (since := h["vars"].get("pve_fehlt_seit")) and (t, i) in self.hosts and \
                    i not in (guests if t == "vm" else nodes):
                day = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(since + KEEP))
                out.append((t, i, None, OK, f"In Proxmox gelöscht, wird am {day} entfernt", []))
        return out

    async def submit(self, results: list[tuple]) -> None:
        """Erst die Server, dann der Rest, damit Icinga abhängige VMs richtig einordnet."""
        limit = asyncio.Semaphore(10)

        async def one(typ, ident, service, state, text, perf):
            host = self.host_of(typ, ident)
            if not host:
                return
            async with limit:
                await self.icinga.action("process-check-result", host, service, plugin_output=text, performance_data=perf,
                                         exit_status=state if service else int(state == CRITICAL))
        await asyncio.gather(*(one(*r) for r in results if r[0] == "server" and not r[2]))
        await asyncio.gather(*(one(*r) for r in results if r[0] != "server" or r[2]))

    # --- Einzelabfragen, zwischengespeichert ------------------------------------------------------------------------
    async def _cached(self, kind: str, g: dict, every: float, path: str, read):
        key = (kind, str(g["vmid"]))
        at, value = self.asked.get(key, (0, None))
        if time.monotonic() - at > every or not at:
            try:
                value = read(await self.pve_get(path))
            except PveError:
                pass  # zum Beispiel kein Guest-Agent in der VM
            self.asked[key] = (time.monotonic(), value)
        return value

    async def config(self, pve: Pve, g: dict) -> dict:
        self.pve_get = pve.get
        return await self._cached("config", g, ONBOOT_EVERY, f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config",
                                  lambda c: c) or {}

    async def macs(self, pve: Pve, g: dict) -> list[str]:
        """MAC-Adressen aus der Konfiguration. Daran erkennt das Monitoring den Agenten in der VM."""
        nets = [str(v) for k, v in (await self.config(pve, g)).items() if re.fullmatch(r"net\d+", k)]
        return sorted({m.lower() for v in nets for m in re.findall(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", v)})

    async def onboot(self, pve: Pve, g: dict) -> bool:
        return bool((await self.config(pve, g)).get("onboot"))

    async def address(self, pve: Pve, g: dict) -> str:
        self.pve_get = pve.get
        if g["type"] == "lxc":
            path, read = "interfaces", first_address
        else:
            path, read = "agent/network-get-interfaces", lambda d: first_address(d.get("result"))
        return await self._cached("address", g, ADDRESS_EVERY, f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/{path}",
                                  read) or ""


def connect() -> Icinga:
    return Icinga(os.environ["ICINGA_URLS"].split(","), "abgleich", _secret("ICINGA_PASSWORD"), os.environ["ICINGA_CA"])


async def tidy() -> None:
    """Entfernt die Hosts von Quellen, die nicht mehr in proxmox.conf stehen. Läuft nach uebernehmen.sh."""
    icinga = connect()
    try:
        for _ in range(30):  # Icinga lädt gerade neu
            try:
                if await icinga.objects("hosts", ["name"], filter='host.name=="proxmox"'):
                    break
            except IcingaError:
                pass
            await asyncio.sleep(2)
        else:
            raise SystemExit("Icinga antwortet nicht, entfernte Proxmox-Quellen wurden nicht aufgeräumt")
        sources = {s["attrs"]["name"] for s in await icinga.objects(
            "services", ["name"], filter='service.check_command=="proxmox-abgleich"')}
        for kind in ("hosts", "services"):
            var = f"{kind[:-1]}.vars.pve_quelle"
            old = [o["name"] for o in await icinga.objects(kind, ["vars"], filter=var)
                   if o["attrs"]["vars"]["pve_quelle"] not in sources]
            for name in old:
                await icinga.delete(kind, name)
            if old:
                print(f"{len(old)} {'Hosts' if kind == 'hosts' else 'Services'} entfernter Proxmox-Quellen gelöscht")
    finally:
        await icinga.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app.state.token = _secret("NOTIFY_TOKEN")
    app.state.icinga = connect()
    app.state.syncs = {}
    yield
    await app.state.icinga.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.post("/abgleich", response_class=PlainTextResponse)
async def abgleich(request: Request, quelle: str = Form(), server: str = Form(), token: str = Form()):
    """Antwort für das Check-Skript: Exit-Code in der ersten Zeile, danach die Ausgabe."""
    if not hmac.compare_digest(request.headers.get("x-notify-token", "").encode(), request.app.state.token.encode()):
        return PlainTextResponse("3\nUngültiges Token", 403)
    sync = request.app.state.syncs.setdefault(quelle, Sync(quelle, request.app.state.icinga))
    try:
        code, text = await sync.run(json.loads(server), token.strip())
    except (PveError, IcingaError) as e:
        code, text = CRITICAL, str(e)
    except Exception:
        log.exception("Abgleich von %s fehlgeschlagen", quelle)
        code, text = UNKNOWN, "Interner Fehler, Einzelheiten im Log des Containers abgleich"
    return f"{code}\n{text}\n"


if __name__ == "__main__":
    asyncio.run(tidy())
