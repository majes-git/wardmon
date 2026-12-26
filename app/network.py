"""Netzwerkgeräte ohne Agent: Funde der Hilfsrechner, Freigabe und Bewertung ihrer Messwerte.

Ein Hilfsrechner ist ein Agent, den agenten.conf einem Standort zuordnet. Seine Funde stehen in den vars seines Hosts, bis
jemand sie in der Web-UI freigibt oder ignoriert. Mehrere Hilfsrechner je Standort vertreten sich gegenseitig.
"""
import re
import time

from fastapi import HTTPException
from pydantic import BaseModel, Field

OK, WARNING, CRITICAL, UNKNOWN = range(4)
DEFAULTS = {"portauslastung": [90, 98], "portfehler": [1, 100], "zertifikat": [21, 7]}
Short = Field("", max_length=255)
MAX_FOUND = 500


class Port(BaseModel):
    port: int = Field(gt=0, lt=65536)
    info: str = Short
    expires: int = 0
    cert: str = Short
    open: bool = True


class Interface(BaseModel):
    index: int
    name: str = Short
    alias: str = Short
    admin: bool
    up: bool
    speed: int = 0
    in_: float = Field(-1, alias="in")
    out: float = -1
    errors: float = 0


class Snmp(BaseModel):
    name: str = Short
    descr: str = Short
    uptime: int = 0
    interfaces: list[Interface] = Field([], max_length=1000)


class Device(BaseModel):
    ip: str = Field(pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    mac: str = Field("", pattern=r"^([0-9a-f]{2}(:[0-9a-f]{2}){5})?$")
    name: str = Short
    kind: str = Short
    alive: bool
    rtt: float = 0
    ports: list[Port] = Field([], max_length=100)
    snmp: Snmp | None = None

    @property
    def key(self) -> str:
        """Woran ein Gerät wiedererkannt wird: MAC-Adresse, hinter einem Router ersatzweise die IP-Adresse."""
        return self.mac or self.ip


class NetReport(BaseModel):
    found: list[Device] | None = Field(None, max_length=8192)
    devices: list[Device] = Field([], max_length=8192)


class Approve(BaseModel):
    helper: str = Field(max_length=255)
    key: str = Field(max_length=17)
    name: str = Field(pattern=r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
    parent: str = Field("", max_length=255)
    ports: list[int] = Field([], max_length=100)
    snmp: bool = False


class Ignore(BaseModel):
    helper: str = Field(max_length=255)
    key: str = Field(max_length=17)
    ignore: bool = True


class Remove(BaseModel):
    host: str = Field(max_length=255)


def speed(bits: float) -> str:
    for unit, f in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)):
        if bits >= f:
            return f"{bits / f:.1f} {unit}"
    return f"{max(bits, 0):.0f} bit/s"


def port_service(i: Interface) -> str:
    return "port-" + (re.sub(r"[^A-Za-z0-9._-]+", "-", i.name).strip("-").lower() or str(i.index))


def evaluate(d: Device, v: dict, limits: dict, now: float) -> dict[str, tuple[int, str, list[str], str]]:
    """Service -> Zustand, Text, Messwerte, Anzeigename. Nur für erreichbare Geräte."""
    out = {}
    warn, crit = limits["zertifikat"]
    for p in d.ports:
        out[f"tcp-{p.port}"] = (OK, f"Port {p.port} ist offen", [], f"Port {p.port}") if p.open else \
            (CRITICAL, f"Port {p.port} antwortet nicht", [], f"Port {p.port}")
        if p.expires:
            days = int((p.expires - now) // 86400)
            state = CRITICAL if days < crit else WARNING if days < warn else OK
            text = f"Zertifikat {p.cert} " + (f"läuft in {days} Tagen ab" if days >= 0 else "ist abgelaufen")
            out[f"zertifikat-{p.port}"] = state, text, [f"tage={days}"], f"Zertifikat Port {p.port}"
    if not v.get("netz_snmp"):
        return out
    if not d.snmp:
        out["snmp"] = UNKNOWN, "Keine Antwort auf SNMP", [], "SNMP"
        return out
    s = d.snmp
    fresh = s.uptime < 900
    out["snmp"] = WARNING if fresh else OK, \
        (f"Vor {s.uptime // 60} min neu gestartet" if fresh else f"Läuft seit {s.uptime // 86400} Tagen") + f", {s.descr}", \
        [f"laufzeit={s.uptime}s"], "SNMP"
    if s.interfaces:
        up = sum(i.up for i in s.interfaces)
        out["ports"] = OK, f"{up} von {len(s.interfaces)} Ports sind verbunden", [f"verbunden={up}"], "Ports gesamt"
    # Ohne Beschreibung hängt an einem Port meist ein Arbeitsplatz, der auch aus sein darf.
    for i in s.interfaces:
        if not i.alias:
            continue
        title = f"Port {i.name}: {i.alias}"
        if not i.admin:
            out[port_service(i)] = OK, "Am Gerät abgeschaltet", [], title
            continue
        if not i.up:
            out[port_service(i)] = CRITICAL, "Keine Verbindung", [], title
            continue
        (uw, uc), (ew, ec) = limits["portauslastung"], limits["portfehler"]
        state, text, perf = OK, "Verbunden" + (f" mit {speed(i.speed * 1e6)}" if i.speed else ""), []
        if i.in_ >= 0:
            busy = 100 * max(i.in_, i.out) / (i.speed * 1e6) if i.speed else 0
            state = CRITICAL if busy >= uc or i.errors >= ec else WARNING if busy >= uw or i.errors >= ew else OK
            text += f", empfängt {speed(i.in_)}, sendet {speed(i.out)}"
            if i.errors:
                text += f", {i.errors:g} Fehler je Sekunde"
            perf = [f"empfang={i.in_:.0f}", f"senden={i.out:.0f}", f"fehler={i.errors:g}"]
        out[port_service(i)] = state, text, perf, title
    return out


class Network:
    """Teil des Gateways. Nutzt dessen Verbindung zu Icinga und dessen Verwaltung der Services."""

    def __init__(self, gateway):
        self.g = gateway
        self.sites: dict[str, str] = {}
        self.sites_at = 0.0

    async def site(self, helper: str) -> str:
        """Nur agenten.conf macht einen Agenten zum Hilfsrechner. Sonst könnte ein gekaperter Rechner Funde erfinden."""
        if time.monotonic() - self.sites_at > 60 or not self.sites_at:
            rows = await self.g.icinga.objects("hostgroups", ["vars"], filter='hostgroup.name=="agenten"')
            conf = ((rows[0]["attrs"]["vars"] or {}).get("hilfsrechner") or {}) if rows else {}
            self.sites = {h.lower(): site for site, hosts in conf.items() for h in hosts}
            self.sites_at = time.monotonic()
        if helper.lower() not in self.sites:
            raise HTTPException(403, f"{helper} ist in agenten.conf nicht als Hilfsrechner eingetragen")
        return self.sites[helper.lower()]

    async def report(self, helper: dict, r: NetReport) -> dict:
        site = await self.site(helper["name"])
        rows = await self.g.icinga.objects("hosts", ["display_name", "address", "vars"])
        hosts = {h["name"]: h["attrs"] for h in rows}
        mine = {n: h for n, h in hosts.items() if (h["vars"] or {}).get("netz_standort") == site}
        if r.found is not None:
            await self.remember(helper["name"], hosts, mine, site, r.found)
        by_ip = {d.ip: d for d in r.devices}
        for name, h in mine.items():
            if d := by_ip.get(h["address"]):
                await self.submit(name, h, d)
        return {"watch": [{"ip": h["address"], "ports": [int(p) for p in h["vars"].get("netz_ports") or ()],
                           "snmp": bool(h["vars"].get("netz_snmp"))} for h in mine.values() if h["address"]]}

    async def remember(self, helper: str, hosts: dict, mine: dict, site: str, found: list[Device]) -> None:
        """Merkt sich neue Geräte und zieht neue IP-Adressen bekannter Geräte nach."""
        keys = {h["vars"]["netz_key"]: n for n, h in mine.items()}
        macs, ips = set(), set()
        for h in hosts.values():
            v = h["vars"] or {}
            if v.get("agent_id") or v.get("pve_typ"):
                macs |= {m.lower() for m in [*(v.get("agent_macs") or ()), *(v.get("pve_macs") or ())]}
                ips.add(h["address"])
        fresh = []
        for d in found:
            if name := keys.get(d.key):
                if mine[name]["address"] != d.ip:
                    await self.g.icinga.modify("hosts", name, {"address": d.ip})
                    mine[name]["address"] = d.ip
            elif d.mac not in macs and d.ip not in ips and d.ip not in {h["address"] for h in mine.values()}:
                fresh.append({"key": d.key, "ip": d.ip, "mac": d.mac, "name": d.name, "kind": d.kind,
                              "ports": [{"port": p.port, "info": p.info} for p in d.ports],
                              "snmp": d.snmp.descr or "ja" if d.snmp else ""})
        # Der Vergleich spart eine Änderung in Icinga bei jedem Bericht
        fresh = fresh[:MAX_FOUND]
        v = hosts[helper]["vars"]
        if fresh != v.get("netz_funde") or v.get("netz_helfer") != site:
            await self.g.icinga.modify("hosts", helper, {"vars.netz_funde": fresh, "vars.netz_helfer": site})

    async def submit(self, name: str, h: dict, d: Device) -> None:
        async with self.g.locks[name]:
            text = f"Antwortet in {d.rtt:.1f} ms" if d.rtt else "Antwortet, aber nicht auf Ping" if d.alive else \
                "Antwortet weder auf Ping noch auf den geprüften Ports"
            await self.g.icinga.action("process-check-result", name, exit_status=0 if d.alive else 1, plugin_output=text,
                                       performance_data=[f"antwortzeit={d.rtt:.2f}ms"] if d.rtt else [])
            if not d.alive:
                return
            limits = {**DEFAULTS, **await self.g.current_limits()}
            results = evaluate(d, h["vars"], limits, time.time())
            keep = set()
            if h["vars"].get("netz_snmp") and not (d.snmp and d.snmp.interfaces):
                keep = {"ports", "port-"}  # Ohne SNMP fehlen die Ports nur vorübergehend, "snmp" meldet das schon
            await self.g.sync_services(name, "server", results, keep)
            await self.g.send_results(name, results)

    # --- Aktionen aus der Web-UI ------------------------------------------------------------------------------------
    async def _helper(self, name: str) -> dict:
        rows = await self.g.icinga.objects("hosts", ["address", "vars"], host=name)
        if not rows or not (rows[0]["attrs"]["vars"] or {}).get("netz_helfer"):
            raise HTTPException(404, "Den Hilfsrechner gibt es nicht")
        return rows[0]["attrs"]["vars"]

    async def approve(self, a: Approve) -> str:
        v = await self._helper(a.helper)
        found = next((f for f in v.get("netz_funde") or [] if f["key"] == a.key), None)
        if not found:
            raise HTTPException(409, "Das Gerät ist nicht mehr unter den Funden")
        hosts = {h["name"].lower(): h["name"] for h in await self.g.icinga.objects("hosts", ["name"])}
        if a.name.lower() in hosts:
            raise HTTPException(409, f"Den Host {a.name} gibt es schon")
        if a.parent and a.parent.lower() not in hosts:
            raise HTTPException(409, f"Den Host {a.parent} gibt es nicht")
        await self.g.icinga.create("hosts", a.name, ["netz-geraet"], {
            "address": found["ip"], "vars.netz_standort": v["netz_helfer"], "vars.netz_key": a.key, "vars.netz_art": found["kind"],
            "vars.netz_ports": sorted(set(a.ports) & {p["port"] for p in found["ports"]}),
            "vars.netz_snmp": a.snmp and bool(found["snmp"])})
        if a.parent:
            parent = hosts[a.parent.lower()]
            await self.g.icinga.create("dependencies", f"{a.name}!netz-{parent}", [], {
                "parent_host_name": parent, "child_host_name": a.name, "disable_notifications": True, "vars.netz": True})
        # Andere Hilfsrechner des Standorts räumen ihre Funde mit dem nächsten Bericht selbst auf.
        await self.g.icinga.modify("hosts", a.helper, {"vars.netz_funde": [f for f in v["netz_funde"] if f["key"] != a.key]})
        return a.name

    async def ignore(self, i: Ignore) -> None:
        old = set((await self._helper(i.helper)).get("netz_ignoriert") or [])
        await self.g.icinga.modify("hosts", i.helper, {
            "vars.netz_ignoriert": sorted(old | {i.key} if i.ignore else old - {i.key})})

    async def remove(self, r: Remove) -> None:
        rows = await self.g.icinga.objects("hosts", ["vars"], host=r.host)
        if not rows or not (rows[0]["attrs"]["vars"] or {}).get("netz_standort"):
            raise HTTPException(409, "Nur freigegebene Netzwerkgeräte lassen sich hier entfernen")
        await self.g.icinga.delete("hosts", r.host)
