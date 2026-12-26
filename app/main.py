import asyncio
import contextlib
import hmac
import json
import logging
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlencode

import httpx
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .alerts import Alert, Alerter, DeliveryError, valid_subscription
from .auth import SESSION_MAX_AGE, Auth, User
from .config import Settings
from .icinga import Icinga, IcingaError
from .store import SEVERITY, Store

HERE = Path(__file__).parent
PAGE_SIZE = 50
audit = logging.getLogger("ui.audit")
LABELS = {"up": "Up", "down": "Down", "unreachable": "Nicht erreichbar", "pending": "Ausstehend", "ok": "OK",
          "warning": "Warnung", "critical": "Kritisch", "unknown": "Unbekannt", "suppressed": "Folgeproblem"}
VIEWS = {"open": "Offen", "handled": "In Bearbeitung", "suppressed": "Folgeprobleme", "soft": "Wird geprüft"}


class LoginRequired(Exception):
    pass


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    s = Settings.from_env()
    app.state.settings = s
    app.state.icinga = Icinga(s.icinga_urls, s.icinga_user, s.icinga_password, s.icinga_ca)
    app.state.store = Store(app.state.icinga, s.poll_interval)
    app.state.auth = Auth(s.users_file, s.session_secret)
    app.state.alerter = Alerter(s, app.state.icinga)
    task = asyncio.create_task(app.state.store.run())
    yield
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    await app.state.alerter.close()
    await app.state.icinga.close()


app = FastAPI(title="Wardmon", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
tpl = Jinja2Templates(directory=HERE / "templates")


def ago(ts: float) -> str:
    s = int(time.time() - ts)
    if ts <= 0:
        return "nie"
    for size, unit in ((86400, "Tg."), (3600, "Std."), (60, "Min.")):
        if s >= size:
            return f"{s // size} {unit}"
    return f"{max(s, 0)} Sek."


def host_url(host: str) -> str:
    return f"/hosts/{quote(host, safe='')}"


def item_url(i) -> str:
    return host_url(i.host) + (f"/services/{quote(i.service, safe='')}" if i.service else "")


tpl.env.filters.update(ago=ago, urlenc=urlencode)
tpl.env.globals.update(labels=LABELS, views=VIEWS, host_url=host_url, item_url=item_url)


@app.middleware("http")
async def headers(request: Request, call_next):
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                                            "form-action 'self'; base-uri 'none'; object-src 'none'")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "same-origin"
    if not request.url.path.startswith("/static"):
        r.headers["Cache-Control"] = "no-store"
    return r


# --- Anmeldung ---------------------------------------------------------------
def cookie_name(request: Request) -> str:
    return "__Host-session" if request.app.state.settings.cookie_secure else "session"


def current_user(request: Request) -> User:
    if user := request.app.state.auth.from_cookie(request.cookies.get(cookie_name(request))):
        return user
    raise LoginRequired


def operator(request: Request, csrf: str = Form(""), user: User = Depends(current_user)) -> User:
    if not hmac.compare_digest(csrf.encode(), user.csrf.encode()):
        raise HTTPException(403, "Ungültiges Formular, bitte Seite neu laden")
    if not user.can_act:
        raise HTTPException(403, "Dafür fehlt dir die Rolle „operator“")
    return user


def api_user(request: Request) -> User:
    auth = request.app.state.auth
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    user = auth.from_token(token) if scheme.lower() == "bearer" and token else \
        auth.from_cookie(request.cookies.get(cookie_name(request)))
    if not user:
        raise HTTPException(401, "Anmeldung erforderlich", {"WWW-Authenticate": "Bearer"})
    return user


@app.exception_handler(LoginRequired)
async def to_login(request: Request, _):
    if request.headers.get("x-live"):
        return JSONResponse({"detail": "Anmeldung erforderlich"}, 401)
    return RedirectResponse("/login", 303)


@app.exception_handler(HTTPException)
async def http_error(request: Request, e: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": e.detail}, e.status_code, e.headers)
    return tpl.TemplateResponse(request, "error.html", {"code": e.status_code, "detail": e.detail}, e.status_code)


failures: dict[str, deque] = defaultdict(lambda: deque(maxlen=5))


@app.get("/login")
async def login_form(request: Request):
    return tpl.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
async def login(request: Request, name: str = Form(), password: str = Form(max_length=256)):
    key = request.client.host if request.client else "?"
    recent = failures[key]
    if len(recent) == 5 and time.monotonic() - recent[0] < 300:
        return tpl.TemplateResponse(request, "login.html", {"error": "Zu viele Versuche, bitte 5 Minuten warten."}, 429)
    session = await asyncio.to_thread(request.app.state.auth.login, name, password)
    if not session:
        recent.append(time.monotonic())
        audit.warning("login fehlgeschlagen name=%r client=%s", name, key)
        return tpl.TemplateResponse(request, "login.html", {"error": "Name oder Passwort ist falsch."}, 401)
    failures.pop(key, None)
    r = RedirectResponse("/", 303)
    r.set_cookie(cookie_name(request), session, max_age=SESSION_MAX_AGE, httponly=True, samesite="lax",
                 secure=request.app.state.settings.cookie_secure, path="/")
    return r


@app.post("/logout")
async def logout(request: Request):
    r = RedirectResponse("/login", 303)
    r.delete_cookie(cookie_name(request), path="/", secure=request.app.state.settings.cookie_secure, httponly=True)
    return r


# --- Seiten ------------------------------------------------------------------
def page(request: Request, user: User, name: str, **ctx):
    store: Store = request.app.state.store
    tz = request.app.state.settings.tz
    return tpl.TemplateResponse(request, name, {
        "user": user, "store": store, "snap": store.snap, "active": name.split(".")[0],
        "clock": lambda ts: datetime.fromtimestamp(ts, tz).strftime("%d.%m.%Y %H:%M"),
        "open_count": sum(i.open for i in store.snap.items()), **ctx})


def select(items, q: str, state: str, group: str, snap) -> list:
    q = q.strip().lower()
    return [i for i in items
            if (not q or q in i.host.lower() or q in i.title.lower() or q in i.address or q in i.output.lower())
            and (not state or state == ("suppressed" if i.service and i.suppressed else i.state))
            and (not group or group in (snap.hosts[i.host].groups if i.host in snap.hosts else ()))]


def paginate(items: list, n: int) -> dict:
    pages = max(1, -(-len(items) // PAGE_SIZE))
    n = min(max(n, 1), pages)
    return {"rows": items[(n - 1) * PAGE_SIZE:n * PAGE_SIZE], "total": len(items), "page": n, "pages": pages}


@app.get("/")
async def dashboard(request: Request, user: User = Depends(current_user)):
    snap = request.app.state.store.snap
    problems = snap.problems()
    return page(request, user, "dashboard.html", summary=snap.summary(), problems=problems[:15], total=len(problems))


@app.get("/problems")
async def problems(request: Request, view: str = "open", page_no: int = Query(1, alias="page"),
                   user: User = Depends(current_user)):
    if view not in VIEWS:
        raise HTTPException(404, "Unbekannte Ansicht")
    snap = request.app.state.store.snap
    counts = {v: len(snap.problems(v)) for v in VIEWS}
    return page(request, user, "problems.html", view=view, counts=counts, query={"view": view},
                **paginate(snap.problems(view), page_no))


async def listing(request, user, kind, q, state, group, page_no):
    snap = request.app.state.store.snap
    found = select(getattr(snap, kind).values(), q, state, group, snap)
    found.sort(key=lambda i: (SEVERITY[i.state], i.host, i.title))
    states = ("up", "down", "unreachable", "pending") if kind == "hosts" else \
        ("ok", "warning", "critical", "unknown", "suppressed", "pending")
    return page(request, user, f"{kind}.html", q=q, state=state, group=group, states=states,
                query={"q": q, "state": state, "group": group}, **paginate(found, page_no))


@app.get("/hosts")
async def hosts(request: Request, q: str = "", state: str = "", group: str = "", page_no: int = Query(1, alias="page"),
                user: User = Depends(current_user)):
    return await listing(request, user, "hosts", q, state, group, page_no)


@app.get("/services")
async def services(request: Request, q: str = "", state: str = "", group: str = "",
                   page_no: int = Query(1, alias="page"), user: User = Depends(current_user)):
    return await listing(request, user, "services", q, state, group, page_no)


@app.get("/downtimes")
async def downtimes(request: Request, user: User = Depends(current_user)):
    snap = request.app.state.store.snap
    return page(request, user, "downtimes.html", rows=snap.own_downtimes(), now=time.time())


@app.get("/hosts/{host}")
@app.get("/hosts/{host}/services/{service}")
async def detail(request: Request, host: str, service: str | None = None, user: User = Depends(current_user)):
    snap = request.app.state.store.snap
    item = snap.services.get((host, service)) if service else snap.hosts.get(host)
    if not item:
        raise HTTPException(404, "Host oder Service nicht gefunden")
    now = time.time()
    comments, error = [], None
    try:
        filt = "comment.host_name==h && comment.service_name==s"
        comments = await request.app.state.icinga.objects(
            "comments", ["author", "text", "entry_time"], filter=filt, filter_vars={"h": host, "s": service or ""})
    except IcingaError as e:
        error = str(e)
    return page(request, user, "detail.html", item=item, services=[] if service else snap.by_host.get(host, []),
                parents=sorted(snap.parents.get(host, ())), behind=snap.descendants(host) if not service else set(),
                downtimes=[d for d in snap.downtimes if d["host_name"] == host and d["service_name"] == (service or "")
                           and d["end_time"] > now],
                comments=sorted((c["attrs"] for c in comments), key=lambda c: -c["entry_time"]), comment_error=error)


# --- Aktionen ----------------------------------------------------------------
async def act(request: Request, user: User, label: str, host: str, service: str, call) -> RedirectResponse:
    store: Store = request.app.state.store
    try:
        await call
    except IcingaError as e:
        audit.warning("%s fehlgeschlagen user=%r host=%r service=%r: %s", label, user.name, host, service, e)
        raise HTTPException(502, f"Aktion fehlgeschlagen: {e}")
    audit.info("%s user=%r host=%r service=%r", label, user.name, host, service)
    with contextlib.suppress(IcingaError):  # Anzeige sofort nachziehen, sonst übernimmt der nächste Durchlauf
        await store.refresh()
    if not host:
        return RedirectResponse("/downtimes", 303)
    return RedirectResponse(host_url(host) + (f"/services/{quote(service, safe='')}" if service else ""), 303)


@app.post("/actions/acknowledge")
async def acknowledge(request: Request, host: str = Form(), service: str = Form(""), comment: str = Form(max_length=1000),
                      user: User = Depends(operator)):
    return await act(request, user, "bestätigt", host, service, request.app.state.icinga.action(
        "acknowledge-problem", host, service or None, author=user.name, comment=comment, sticky=True, notify=True))


@app.post("/actions/unacknowledge")
async def unacknowledge(request: Request, host: str = Form(), service: str = Form(""), user: User = Depends(operator)):
    return await act(request, user, "bestätigung entfernt", host, service, request.app.state.icinga.action(
        "remove-acknowledgement", host, service or None))


@app.post("/actions/recheck")
async def recheck(request: Request, host: str = Form(), service: str = Form(""), user: User = Depends(operator)):
    return await act(request, user, "neu geprüft", host, service, request.app.state.icinga.action(
        "reschedule-check", host, service or None, force=True))


@app.post("/actions/downtime")
async def downtime(request: Request, host: str = Form(), service: str = Form(""), comment: str = Form(max_length=1000),
                   start: str = Form(""), minutes: int = Form(ge=5, le=43200), children: bool = Form(False),
                   user: User = Depends(operator)):
    try:
        begin = datetime.fromisoformat(start).replace(tzinfo=request.app.state.settings.tz).timestamp() if start \
            else time.time()
    except ValueError:
        raise HTTPException(400, "Ungültige Startzeit")
    if begin + minutes * 60 <= time.time():
        raise HTTPException(400, "Das Wartungsfenster liegt in der Vergangenheit")
    extra = {} if service else {
        "all_services": True, "child_options": "DowntimeNonTriggeredChildren" if children else "DowntimeNoChildren"}
    return await act(request, user, "wartung geplant", host, service, request.app.state.icinga.action(
        "schedule-downtime", host, service or None, author=user.name, comment=comment, fixed=True,
        start_time=begin, end_time=begin + minutes * 60, **extra))


@app.post("/actions/remove-downtime")
async def remove_downtime(request: Request, name: str = Form(), user: User = Depends(operator)):
    store: Store = request.app.state.store
    main = next((d for d in store.snap.downtimes if d["name"] == name), None)
    if not main:
        raise HTTPException(404, "Wartungsfenster nicht gefunden")

    async def remove():
        for d in [main, *store.snap.downtime_family(main)]:
            if not d["parent"]:  # Services des Hosts beendet Icinga selbst mit
                await request.app.state.icinga.remove_downtime(d["name"])

    return await act(request, user, f"wartung entfernt {name!r}", "", "", remove())


# --- Alarmierung -------------------------------------------------------------
STATE_NAMES = {"DOWN": "nicht erreichbar", "CRITICAL": "kritisch", "WARNING": "auf Warnung", "UNKNOWN": "unbekannt"}


@app.post("/internal/notify")
async def notify(request: Request, user: str = Form(), type: str = Form(), host: str = Form(), service: str = Form(""),
                 state: str = Form(""), output: str = Form(""), author: str = Form(""), comment: str = Form("")):
    """Nimmt Benachrichtigungen vom NotificationCommand der Icinga-Master an."""
    token = request.app.state.settings.notify_token
    if not token or not hmac.compare_digest(request.headers.get("x-notify-token", "").encode(), token.encode()):
        return JSONResponse({"detail": "Ungültiges Token"}, 403)
    try:
        await request.app.state.alerter.submit(user, Alert(type.upper(), host, service, STATE_NAMES.get(state, state),
                                                           output, author, comment))
    except (DeliveryError, IcingaError) as e:
        return JSONResponse({"detail": str(e)}, 502)
    return {"ok": True}


@app.get("/internal/watch")
async def watch(request: Request):
    """Abfrage durch den Wächter im HQ: Zustand dieses Knotens und wen er bei einem Ausfall alarmieren soll."""
    s, store = request.app.state.settings, request.app.state.store
    if not s.watch_token or not hmac.compare_digest(request.headers.get("x-watch-token", "").encode(),
                                                    s.watch_token.encode()):
        return JSONResponse({"detail": "Ungültiges Token"}, 403)
    a, icinga = request.app.state.alerter, request.app.state.icinga
    answer = {"node": s.node, "stale": store.stale, "masters": await icinga.masters(), "contacts": None, "stages": None}
    with contextlib.suppress(IcingaError):
        answer["contacts"], answer["stages"] = await a.contacts(), await a.stages()
    with contextlib.suppress(IcingaError):  # Host fehlt, solange WaechterAktiv nicht gesetzt ist
        await icinga.heartbeat("waechter", "OK - Wächter meldet sich")
    return answer


@app.get("/network")
async def network(request: Request, done: str = "", user: User = Depends(current_user)):
    try:
        rows = await request.app.state.icinga.objects(
            "hosts", ["display_name", "vars", "address"], filter="host.vars.netz_helfer || host.vars.netz_standort")
        error = None
    except IcingaError as e:
        rows, error = [], str(e)
    helpers, seen = [], set()
    for h in rows:
        v = h["attrs"]["vars"]
        if site := v.get("netz_helfer"):
            ignored = set(v.get("netz_ignoriert") or [])
            # Zwei Hilfsrechner eines Standorts finden dieselben Geräte, eines davon genügt.
            found = [f for f in v.get("netz_funde") or [] if (site, f["key"]) not in seen]
            seen |= {(site, f["key"]) for f in found}
            helpers.append({"name": h["name"], "site": site, "new": [f for f in found if f["key"] not in ignored],
                            "ignored": [f for f in found if f["key"] in ignored]})
    devices = [{"name": h["name"], "address": h["attrs"]["address"], **h["attrs"]["vars"]}
               for h in rows if h["attrs"]["vars"].get("netz_standort")]
    return page(request, user, "network.html", helpers=helpers, devices=devices, error=error, done=done[:100])


async def gateway(request: Request, user: User, action: str, body: dict, done: str) -> RedirectResponse:
    s = request.app.state.settings
    if not s.gateway_url:
        raise HTTPException(503, "Das Agent-Gateway ist nicht eingerichtet")
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=20) as c:
            r = await c.post(f"{s.gateway_url}/internal/network/{action}", json=body, headers={"X-Notify-Token": s.notify_token})
    except httpx.HTTPError as e:
        raise HTTPException(503, "Das Agent-Gateway antwortet nicht") from e
    if r.status_code != 200:
        detail = r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else None
        raise HTTPException(r.status_code, detail if isinstance(detail, str) else "Ungültige Eingabe")
    audit.info("Netzwerk %s user=%r %r", action, user.name, body)
    return RedirectResponse(f"/network?done={quote(done)}", 303)


@app.post("/network/approve")
async def network_approve(request: Request, helper: str = Form(), key: str = Form(), name: str = Form(), parent: str = Form(""),
                          ports: list[int] = Form([]), snmp: bool = Form(False), user: User = Depends(operator)):
    body = {"helper": helper, "key": key, "name": name.strip(), "parent": parent.strip(), "ports": ports, "snmp": snmp}
    return await gateway(request, user, "approve", body, f"{name.strip()} wird jetzt überwacht")


@app.post("/network/ignore")
async def network_ignore(request: Request, helper: str = Form(), key: str = Form(), ignore: bool = Form(True),
                         user: User = Depends(operator)):
    return await gateway(request, user, "ignore", {"helper": helper, "key": key, "ignore": ignore},
                         "Das Gerät ist ausgeblendet" if ignore else "Das Gerät erscheint wieder unter den Funden")


@app.post("/network/remove")
async def network_remove(request: Request, host: str = Form(), user: User = Depends(operator)):
    return await gateway(request, user, "remove", {"host": host}, f"{host} ist entfernt")


@app.get("/alerts")
async def alerts(request: Request, sent: str = "", user: User = Depends(current_user)):
    a: Alerter = request.app.state.alerter
    try:
        contacts, stages, error = await a.contacts(), await a.stages(), None
    except IcingaError as e:
        contacts, stages, error = {}, {}, str(e)
    return page(request, user, "alerts.html", contacts=contacts, stages=stages, error=error, me=contacts.get(user.name),
                push_key=a.sender.public_key, mail=bool(request.app.state.settings.smtp_host), sent=sent[:60])


def own_form(csrf: str = Form(""), user: User = Depends(current_user)) -> User:
    """Für Einstellungen des eigenen Kontos, auch ohne Operator-Rolle."""
    if not hmac.compare_digest(csrf.encode(), user.csrf.encode()):
        raise HTTPException(403, "Ungültiges Formular, bitte Seite neu laden")
    return user


@app.post("/alerts/devices")
async def add_device(request: Request, subscription: str = Form(max_length=4000), label: str = Form("Gerät"),
                     user: User = Depends(own_form)):
    try:
        sub = json.loads(subscription)
    except ValueError:
        sub = None
    if not isinstance(sub, dict) or not valid_subscription(sub, request.app.state.settings.push_extra_hosts):
        raise HTTPException(400, "Dieser Push-Dienst wird nicht unterstützt")
    try:
        await request.app.state.alerter.add_device(user.name, label, sub)
    except IcingaError as e:
        raise HTTPException(502, str(e))
    audit.info("push-gerät hinzugefügt user=%r label=%r", user.name, label[:60])
    return RedirectResponse("/alerts", 303)


@app.post("/alerts/devices/remove")
async def drop_device(request: Request, endpoint: str = Form(), user: User = Depends(own_form)):
    try:
        await request.app.state.alerter.remove_device(user.name, endpoint)
    except IcingaError as e:
        raise HTTPException(502, str(e))
    return RedirectResponse("/alerts", 303)


@app.post("/alerts/test")
async def test_alert(request: Request, user: User = Depends(own_form)):
    alert = Alert("TEST", "Testalarm", "", "", "Wenn du das liest, funktioniert dieser Weg.")
    try:
        ways = await request.app.state.alerter.deliver(user.name, [alert])
    except (DeliveryError, IcingaError) as e:
        raise HTTPException(502, f"Testalarm fehlgeschlagen: {e}")
    return RedirectResponse("/alerts?" + urlencode({"sent": " und ".join(ways)}), 303)


@app.get("/sw.js")
async def service_worker():
    return FileResponse(HERE / "static" / "sw.js", media_type="text/javascript")


@app.get("/manifest.webmanifest")
async def manifest():
    return FileResponse(HERE / "static" / "manifest.webmanifest", media_type="application/manifest+json")


# --- REST-API ----------------------------------------------------------------
@app.get("/api/v1/status")
async def api_status(request: Request, _: User = Depends(api_user)):
    s: Store = request.app.state.store
    return {"taken": s.snap.taken, "stale": s.stale, "refresh_seconds": round(s.duration, 3), **s.snap.summary()}


@app.get("/api/v1/problems")
async def api_problems(request: Request, view: str = "open", _: User = Depends(api_user)):
    if view not in VIEWS:
        raise HTTPException(404, "Unbekannte Ansicht")
    return [i.as_dict() for i in request.app.state.store.snap.problems(view)]


@app.get("/api/v1/{kind}")
async def api_list(request: Request, kind: str, q: str = "", state: str = "", group: str = "",
                   limit: int = Query(500, ge=1, le=5000), offset: int = Query(0, ge=0), _: User = Depends(api_user)):
    if kind not in ("hosts", "services"):
        raise HTTPException(404, "Nicht gefunden")
    snap = request.app.state.store.snap
    found = select(getattr(snap, kind).values(), q, state, group, snap)
    return {"total": len(found), "results": [i.as_dict() for i in found[offset:offset + limit]]}


@app.get("/healthz")
async def healthz(request: Request):
    """Für den Load-Balancer: 503, sobald diese Instanz veraltete Daten zeigt."""
    stale = request.app.state.store.stale
    return JSONResponse({"ok": not stale}, 503 if stale else 200)
