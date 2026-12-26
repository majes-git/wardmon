"""Gegenstelle der Agenten: registriert sie, nimmt ihre Berichte an, bewertet sie und gibt Ergebnisse an Icinga weiter.

Eigener Dienst mit eigenem API-Benutzer hinter Caddy (Port 8444). Caddy prüft das Zertifikat des Agenten und reicht
dessen Kennung weiter. Zustand liegt nur in Icinga, deshalb kann jeder Agent mit jedem der beiden Knoten sprechen.
"""
import asyncio
import base64
import datetime
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import sys
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .config import _secret
from .icinga import Icinga, IcingaError
from .network import Approve, Ignore, NetReport, Network, Remove

log = logging.getLogger("gateway")
OK, WARNING, CRITICAL, UNKNOWN = range(4)
CERT_DAYS = 365
RESEND = 300  # Unveränderte gute Ergebnisse nur alle fünf Minuten weitergeben
FORGET = 7 * 86400  # So lange bleibt ein Service, den der Agent nicht mehr meldet
DEFAULTS = {"cpu": [90, 98], "arbeitsspeicher": [90, 97], "platte": [85, 95], "sicherheitsupdates": [1, 25]}
SERVER_NAME = "agent-gateway"


# --- Datenmodell: Alles vom Agenten ist begrenzt, denn ein übernommener Host kann beliebige Berichte schicken --------
Short = Field("", max_length=255)


class Info(BaseModel):
    hostname: str = Field(pattern=r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
    address: str = Short
    ips: list[str] = Field([], max_length=100)
    macs: list[str] = Field([], max_length=100)
    os: str = Short
    platform: str = Short
    version: str = Short
    kernel: str = Short
    arch: str = Short
    agent: str = Short


class Filesystem(BaseModel):
    path: str = Field(max_length=500)
    total: int = Field(gt=0)
    used: int
    free: int
    inodes: float = 0


class Container(BaseModel):
    name: str = Short
    image: str = Field("", max_length=500)
    state: str = Short
    status: str = Short


class Updates(BaseModel):
    checked: int
    total: int
    security: int
    names: list[str] = Field([], max_length=20)
    error: str = Field("", max_length=2000)


class Report(BaseModel):
    time: int
    info: Info
    uptime: int
    cpu: float
    mem_total: int
    mem_used: int
    filesystems: list[Filesystem] = Field([], max_length=60)
    failed: list[str] = Field([], max_length=500)
    docker: list[Container] | None = Field(None, max_length=2000)
    reboot: bool = False
    updates: Updates | None = None
    errors: list[str] = Field([], max_length=20)


class Enroll(BaseModel):
    token: str = Field(max_length=1000)
    csr: str = Field(max_length=5000)
    rolle: str = Field(pattern="^(server|client)$")
    info: Info


class Renew(BaseModel):
    csr: str = Field(max_length=5000)


# --- Bewertung -------------------------------------------------------------------------------------------------------
def level(value: float, limits: list[float]) -> int:
    return CRITICAL if value >= limits[1] else WARNING if value >= limits[0] else OK


def some(names: list[str], limit: int = 8) -> str:
    return ", ".join(names[:limit]) + (f" und {len(names) - limit} weitere" if len(names) > limit else "")


def gib(n: float) -> str:
    return f"{n / 2**30:.1f} GiB"


def disk_name(path: str) -> str:
    return "platte-" + (re.sub(r"[^A-Za-z0-9._-]+", "-", path).strip("-").lower() or "root")


def evaluate(r: Report, limits: dict, now: float) -> dict[str, tuple[int, str, list[str], str]]:
    """Service -> Zustand, Text, Messwerte, Anzeigename."""
    out = {}
    skew = r.time - now
    state, text = OK, f"Agent {r.info.agent} auf {r.info.platform} {r.info.version}, läuft seit {r.uptime // 86400} Tagen"
    if abs(skew) > 60:
        state, text = WARNING, f"Die Uhr geht {abs(skew):.0f} s {'vor' if skew > 0 else 'nach'}"
    if r.errors:
        state, text = WARNING, "Nicht alles ließ sich erheben: " + some(r.errors, 3)
    out["agent"] = state, text, [f"laufzeit={r.uptime}s"], "Agent"

    w, c = limits["cpu"]
    out["cpu"] = level(r.cpu, limits["cpu"]), f"CPU zu {r.cpu:.0f} % ausgelastet", [f"cpu={r.cpu:.1f}%;{w};{c};0;100"], "CPU"
    if r.mem_total:
        p, (w, c) = 100 * r.mem_used / r.mem_total, limits["arbeitsspeicher"]
        out["arbeitsspeicher"] = level(p, (w, c)), f"{p:.0f} % von {gib(r.mem_total)} belegt", \
            [f"belegt={p:.1f}%;{w};{c};0;100"], "Arbeitsspeicher"
    for f in r.filesystems:
        # Wie df: Für root reservierter Platz zählt als belegt
        p, (w, c) = 100 * f.used / max(f.used + f.free, 1), limits["platte"]
        text = f"{f.path} zu {p:.0f} % belegt, {gib(f.free)} frei"
        if f.inodes >= w:
            text += f", Inodes zu {f.inodes:.0f} % belegt"
        out[disk_name(f.path)] = level(max(p, f.inodes), (w, c)), text, \
            [f"belegt={p:.1f}%;{w};{c};0;100", f"inodes={f.inodes:.1f}%;{w};{c};0;100"], f"Platte {f.path}"
    if r.info.os != "darwin":
        out["dienste"] = (CRITICAL, f"{len(r.failed)} fehlgeschlagen: {some(r.failed)}", [], "Dienste") if r.failed else \
            (OK, "Kein Dienst ist fehlgeschlagen", [], "Dienste")
        out["neustart"] = (WARNING, "Ein Neustart steht aus, vermutlich nach einem Update", [], "Neustart") if r.reboot else \
            (OK, "Kein Neustart nötig", [], "Neustart")
    if r.docker is not None:
        bad = [f"{x.name} ({x.status})" for x in r.docker
               if x.state in ("restarting", "dead") or "(unhealthy)" in x.status]
        running = sum(x.state == "running" for x in r.docker)
        out["docker"] = (CRITICAL if bad else OK, f"Gestört: {some(bad)}" if bad else
                         f"{running} von {len(r.docker)} Containern laufen", [f"laufend={running}"], "Docker")
    if u := r.updates:
        if u.error:
            state, text = UNKNOWN, u.error[:300]
        elif u.security > 0:
            state = level(u.security, limits["sicherheitsupdates"])
            text = f"{u.security} Sicherheitsupdates, {u.total} Updates insgesamt: {some(u.names)}"
        elif u.total:
            state = OK
            text = f"{u.total} Updates verfügbar{', kein Sicherheitsupdate' if u.security == 0 else ''}: {some(u.names)}"
        else:
            state, text = OK, "Das System ist aktuell"
        out["updates"] = state, text, [f"sicherheit={max(u.security, 0)}", f"gesamt={u.total}"], "Updates"
    return out


# --- Zertifikate und Token ---------------------------------------------------------------------------------------------
class Authority:
    def __init__(self, folder: Path):
        self.cert = x509.load_pem_x509_certificate((folder / "ca.crt").read_bytes())
        self.key = serialization.load_pem_private_key((folder / "ca.key").read_bytes(), None)
        self.secret = (folder / "token-secret").read_text().strip().encode()

    def issue(self, csr_pem: str, agent: str) -> str:
        """Nimmt aus der Anforderung nur den Schlüssel, alles andere bestimmt die Zentrale."""
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
            valid = csr.is_signature_valid and isinstance(csr.public_key(), ec.EllipticCurvePublicKey)
        except Exception:
            valid = False
        if not valid:
            raise HTTPException(400, "Ungültige Zertifikatsanforderung")
        return sign(self.cert, self.key, csr.public_key(), agent, CERT_DAYS, ExtendedKeyUsageOID.CLIENT_AUTH)

    # Token: Ablaufzeit . Hostname zum Ersetzen (base64, meist leer) . Prüfsumme . SHA-256 der CA
    def token(self, hours: float, replace: str = "") -> str:
        head = f"{int(time.time() + hours * 3600)}.{base64.urlsafe_b64encode(replace.encode()).decode().rstrip('=')}"
        return f"{head}.{self._mac(head)}.{self.cert.fingerprint(hashes.SHA256()).hex()}"

    def check(self, token: str) -> str:
        """Gibt den Host zurück, den das Token ersetzen darf, meist keinen."""
        try:
            until, name, mac, _ = token.split(".")
            good = hmac.compare_digest(mac.encode(), self._mac(f"{until}.{name}").encode())
            expired = int(until) < time.time()
            host = base64.urlsafe_b64decode(name + "=" * (-len(name) % 4)).decode()
        except ValueError:
            good = False
        if not good:
            raise HTTPException(403, "Ungültiges Token")
        if expired:
            raise HTTPException(403, "Das Token ist abgelaufen")
        return host

    def _mac(self, text: str) -> str:
        return hmac.new(self.secret, text.encode(), hashlib.sha256).hexdigest()


def sign(ca, ca_key, public_key, name: str, days: int, usage, dns: str = "") -> str:
    now = datetime.datetime.now(datetime.UTC)
    b = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])) \
        .issuer_name(ca.subject).public_key(public_key).serial_number(x509.random_serial_number()) \
        .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=days)) \
        .add_extension(x509.BasicConstraints(False, None), True) \
        .add_extension(x509.ExtendedKeyUsage([usage]), False) \
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
    if dns:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), False)
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def create_authority(folder: Path) -> None:
    """Einmalig bei der Einrichtung: eigene CA nur für Agenten und das Serverzertifikat für Port 8444."""
    now, name = datetime.datetime.now(datetime.UTC), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Wardmon-Agenten")])
    key = ec.generate_private_key(ec.SECP256R1())
    ca = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()) \
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1)) \
        .not_valid_after(now + datetime.timedelta(days=7300)).add_extension(x509.BasicConstraints(True, 0), True) \
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False) \
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True) \
        .sign(key, hashes.SHA256())
    server = ec.generate_private_key(ec.SECP256R1())
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    (folder / "ca.crt").write_bytes(ca_pem)
    (folder / "ca.key").write_bytes(pem(key))
    # Mit CA in der Kette: Beim Registrieren kennt der Agent nur deren Prüfsumme aus dem Token.
    (folder / "server.crt").write_text(
        sign(ca, key, server.public_key(), SERVER_NAME, 7300, ExtendedKeyUsageOID.SERVER_AUTH, SERVER_NAME) + ca_pem.decode())
    (folder / "server.key").write_bytes(pem(server))
    (folder / "token-secret").write_text(os.urandom(32).hex())


# --- Icinga ------------------------------------------------------------------------------------------------------------
class Gateway:
    def __init__(self, icinga: Icinga, authority: Authority):
        self.icinga, self.authority = icinga, authority
        self.agents: dict[str, dict] = {}
        self.loaded = 0.0
        self.limits, self.limits_at = DEFAULTS, 0.0
        self.services: dict[str, tuple[float, dict]] = {}
        self.sent: dict[tuple[str, str], tuple[int, float]] = {}
        self.locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.enrolling = asyncio.Lock()
        self.network = Network(self)

    async def refresh(self) -> None:
        rows = await self.icinga.objects("hosts", ["address", "vars"], filter="host.vars.agent_id")
        self.agents = {h["attrs"]["vars"]["agent_id"]: {"name": h["name"], **h["attrs"]} for h in rows}
        self.loaded = time.monotonic()

    async def host(self, agent: str) -> dict:
        """Der Host dieses Agenten. Wer ihn in Icinga löscht, sperrt damit auch den Agenten."""
        age = time.monotonic() - self.loaded
        if age > 60 or (agent not in self.agents and age > 5) or not self.loaded:
            await self.refresh()
        if agent not in self.agents:
            raise HTTPException(403, "Dieser Agent ist nicht oder nicht mehr registriert")
        return self.agents[agent]

    async def current_limits(self) -> dict:
        if time.monotonic() - self.limits_at > 60 or not self.limits_at:
            rows = await self.icinga.objects("hostgroups", ["vars"], filter='hostgroup.name=="agenten"')
            own = ((rows[0]["attrs"]["vars"] or {}).get("grenzen") or {}) if rows else {}
            self.limits, self.limits_at = {**DEFAULTS, **own}, time.monotonic()
        return self.limits

    async def enroll(self, e: Enroll) -> dict:
        replace = self.authority.check(e.token)
        info, agent = e.info, str(uuid.uuid4())
        async with self.enrolling:
            hosts = {h["name"]: {"name": h["name"], **h["attrs"]}
                     for h in await self.icinga.objects("hosts", ["name", "address", "vars"])}
            attrs = {"vars.agent_id": agent, "vars.agent_rolle": e.rolle, **self.details(info)}
            if replace:
                if replace not in hosts or not (hosts[replace]["vars"] or {}).get("agent_id"):
                    raise HTTPException(409, f"Den Host {replace} mit Agent gibt es nicht")
                target = hosts[replace]
            else:
                target = self.same_machine(info, hosts)
            if target:
                await self.icinga.modify("hosts", target["name"], attrs)
                name = target["name"]
            else:
                name = self.free_name(info, hosts)
                address = {"address": self.address(info)}
                await self.icinga.create("hosts", name, [f"agent-{e.rolle}"], {**address, **attrs, "display_name": name})
            await self.refresh()
        log.info("Registriert: %s (%s %s) als %r", info.hostname, info.platform, info.version, name)
        return {"host": name, "certificate": self.authority.issue(e.csr, agent)}

    @staticmethod
    def details(i: Info) -> dict:
        return {"vars.agent_macs": sorted({m.lower() for m in i.macs}), "vars.os": i.os, "vars.os_name": i.platform,
                "vars.os_version": i.version, "vars.kernel": i.kernel, "vars.agent_version": i.agent}

    @staticmethod
    def address(i: Info) -> str:
        try:
            return str(ipaddress.ip_address(i.address))
        except ValueError:
            return ""

    @staticmethod
    def same_machine(info: Info, hosts: dict) -> dict | None:
        """Findet die VM oder den Server, den der Proxmox-Abgleich schon angelegt hat."""
        macs, short = {m.lower() for m in info.macs}, info.hostname.partition(".")[0].lower()
        for h in hosts.values():
            v = h["vars"] or {}
            if not v.get("pve_typ") or v.get("agent_id"):
                continue
            if macs & set(v.get("pve_macs") or ()):
                return h
            if v["pve_typ"] == "server" and v["pve_id"].lower() == short and h["address"] in info.ips:
                return h
        return None

    @staticmethod
    def free_name(info: Info, hosts: dict) -> str:
        taken = {n.lower() for n in hosts}
        name = info.hostname.lower()
        if name not in taken:
            return name
        v = next(h["vars"] or {} for n, h in hosts.items() if n.lower() == name)
        if v.get("agent_id"):
            raise HTTPException(409, f"{name} ist schon registriert. Nach einer Neuinstallation hilft ein Token von "
                                     f"agent-token.sh --ersetzen {name}")
        return next(n for n in (f"{name}-agent", *(f"{name}-agent-{i}" for i in range(2, 1000))) if n not in taken)

    async def report(self, agent: str, r: Report) -> None:
        h = await self.host(agent)
        name = h["name"]
        async with self.locks[name]:
            v = h["vars"]
            change = {k: x for k, x in self.details(r.info).items() if v.get(k[5:]) != x}
            own = not v.get("pve_typ")  # Bei Proxmox-VMs bestimmt der Abgleich Adresse und Host-Zustand
            if own and (a := self.address(r.info)) and a != h["address"]:
                change["address"] = a
            if change:
                await self.icinga.modify("hosts", name, change)
                h["address"] = change.get("address", h["address"])
                v.update({k[5:]: x for k, x in change.items() if k != "address"})
            results = evaluate(r, await self.current_limits(), time.time())
            # Ein frisch gestarteter Agent sucht noch nach Updates.
            await self.sync_services(name, v["agent_rolle"], results, set() if r.updates else {"updates"})
            if own:
                await self.icinga.action("process-check-result", name, exit_status=0,
                                         plugin_output="Der Agent meldet sich")
            await self.send_results(name, results)

    async def send_results(self, host: str, results: dict) -> None:
        now = time.time()
        for service, (state, text, perf, _) in results.items():
            old, at = self.sent.get((host, service), (None, 0))
            # Schlechte Zustände immer senden, sonst zählt Icinga die Versuche nicht. "agent" hält die Frist ein.
            if state == old == OK and now - at < RESEND and service != "agent":
                continue
            await self.icinga.action("process-check-result", host, service, exit_status=state, plugin_output=text,
                                     performance_data=perf)
            self.sent[host, service] = state, now

    async def sync_services(self, host: str, role: str, results: dict, keep: set[str]) -> None:
        """Legt fehlende Services an. Verschwundene bleiben eine Woche als Störung sichtbar, etwa ein fehlendes Laufwerk.
        keep nennt Services (oder mit "-" am Ende einen Namensanfang), deren Fehlen gerade nichts bedeutet."""
        at, have = self.services.get(host, (0, {}))
        if time.monotonic() - at > 3600 or not at:
            have = {o["name"].partition("!")[2]: o["attrs"] for o in await self.icinga.objects(
                "services", ["display_name", "state", "last_state_change"], filter="service.vars.agent && host.name==h",
                filter_vars={"h": host})}
        for s, (*_, title) in results.items():
            if s not in have:
                template = f"agent-frist-{role}" if s == "agent" else "agent-wert"
                await self.icinga.create("services", f"{host}!{s}", [template], {"display_name": title, "vars.agent": True})
                have[s] = {"display_name": title}
        for s in [s for s in have if s not in results]:
            if s in keep or any(k.endswith("-") and s.startswith(k) for k in keep):
                continue
            if have[s].get("state") == UNKNOWN and time.time() - have[s]["last_state_change"] > FORGET:
                await self.icinga.delete("services", f"{host}!{s}")
                del have[s]
                continue
            results[s] = UNKNOWN, "Der Agent meldet das nicht mehr. Bleibt es so, verschwindet der Service nach 7 Tagen", \
                [], have[s]["display_name"]
        self.services[host] = at if time.monotonic() - at <= 3600 and at else time.monotonic(), have


# --- HTTP --------------------------------------------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    icinga = Icinga(os.environ["ICINGA_URLS"].split(","), "agenten", _secret("ICINGA_PASSWORD"), os.environ["ICINGA_CA"])
    app.state.gateway = Gateway(icinga, Authority(Path(os.environ["AGENT_CA_DIR"])))
    app.state.notify_token = _secret("NOTIFY_TOKEN")
    yield
    await icinga.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(IcingaError)
async def icinga_error(request: Request, e: IcingaError):
    log.warning("%s: %s", request.url.path, e)
    return JSONResponse({"detail": "Icinga ist gerade nicht erreichbar"}, 503)


def agent_id(request: Request) -> str:
    """Caddy setzt den Header immer selbst, ohne gültiges Zertifikat bleibt er leer."""
    m = re.fullmatch(r"CN=([0-9a-f-]{36})", request.headers.get("x-agent-subject", ""))
    if not m:
        raise HTTPException(401, "Kein gültiges Zertifikat")
    return m[1]


@app.post("/agent/v1/network")
async def network(request: Request, body: NetReport):
    g = request.app.state.gateway
    return await g.network.report(await g.host(agent_id(request)), body)


def internal(request: Request) -> Network:
    """Nur für die Web-UI. Caddy leitet von Port 8444 ausschließlich /agent/v1/ hierher."""
    if not hmac.compare_digest(request.headers.get("x-notify-token", "").encode(), request.app.state.notify_token.encode()):
        raise HTTPException(403, "Ungültiges Token")
    return request.app.state.gateway.network


@app.post("/internal/network/approve")
async def approve(request: Request, body: Approve):
    return {"host": await internal(request).approve(body)}


@app.post("/internal/network/ignore")
async def ignore(request: Request, body: Ignore):
    await internal(request).ignore(body)
    return {}


@app.post("/internal/network/remove")
async def remove(request: Request, body: Remove):
    await internal(request).remove(body)
    return {}


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.post("/agent/v1/enroll")
async def enroll(request: Request, body: Enroll):
    return await request.app.state.gateway.enroll(body)


@app.post("/agent/v1/renew")
async def renew(request: Request, body: Renew):
    g, agent = request.app.state.gateway, agent_id(request)
    await g.host(agent)
    return {"certificate": g.authority.issue(body.csr, agent)}


@app.post("/agent/v1/report")
async def report(request: Request, body: Report):
    await request.app.state.gateway.report(agent_id(request), body)
    return {}


if __name__ == "__main__":
    folder = Path(os.environ.get("AGENT_CA_DIR", "/run/agent-ca"))
    if sys.argv[1] == "ca":
        create_authority(folder)
    else:  # token <Stunden> [Host]
        print(Authority(folder).token(float(sys.argv[2]), *sys.argv[3:4]))
