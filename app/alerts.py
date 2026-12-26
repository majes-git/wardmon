"""Zustellung von Alarmen per E-Mail und Web Push.

Wann wer alarmiert wird (Stufen, Wiederholung, Bestätigung, Abhängigkeiten, Wartung) entscheidet Icinga. Dieser Teil
verschickt nur und fasst zusammen, wenn viele Alarme auf einmal kommen.
"""
import asyncio
import json
import logging
import smtplib
import ssl
import time
from collections import defaultdict
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import quote, urlsplit

import requests
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from py_vapid import Vapid02, b64urlencode
from pywebpush import WebPushException, webpush

from .config import MailPush, Settings
from .icinga import Icinga, IcingaError

log = logging.getLogger("ui.alerts")
PUSH_HOSTS = ("push.apple.com", "fcm.googleapis.com", "push.services.mozilla.com", "notify.windows.com")
BURST, WINDOW = 5, 60  # so viele Alarme einzeln je Empfänger und Minute, der Rest kommt gesammelt
MAX_DEVICES = 10
TITLES = {"PROBLEM": "", "RECOVERY": "Behoben: ", "ACKNOWLEDGEMENT": "Bestätigt: ", "DOWNTIMESTART": "Wartung beginnt: ",
          "DOWNTIMEEND": "Wartung beendet: ", "TEST": ""}


@dataclass
class Alert:
    type: str
    host: str
    service: str
    state: str
    output: str
    author: str = ""
    comment: str = ""
    stage: str = ""

    @property
    def title(self) -> str:
        what = f"{self.service} auf {self.host}" if self.service else self.host
        return f"{TITLES.get(self.type, self.type + ': ')}{what}{' ist ' + self.state if self.type == 'PROBLEM' else ''}"

    @property
    def body(self) -> str:
        lines = [self.output[:600]]
        if self.comment:
            lines.append(f"{self.author}: {self.comment}"[:300])
        return "\n".join(filter(None, lines))

    @property
    def path(self) -> str:
        if self.type == "TEST":
            return "/alerts"
        return f"/hosts/{quote(self.host, safe='')}" + (f"/services/{quote(self.service, safe='')}" if self.service else "")


class DeliveryError(Exception):
    pass


def valid_subscription(sub: dict, extra_hosts: list[str]) -> bool:
    """Nur bekannte Push-Dienste zulassen, sonst ließe sich der Server auf beliebige Adressen lenken."""
    try:
        url = urlsplit(sub["endpoint"])
        keys = sub["keys"]
        ok = isinstance(keys["p256dh"], str) and isinstance(keys["auth"], str) and len(sub["endpoint"]) < 1500
    except (KeyError, TypeError, ValueError):
        return False
    host = url.hostname or ""
    if host in extra_hosts:
        return ok
    return ok and url.scheme == "https" and url.port in (None, 443) and \
        any(host == h or host.endswith("." + h) for h in PUSH_HOSTS)


class Sender:
    """Verschickt eine Nachricht über alle Wege eines Kontakts."""

    def __init__(self, s: MailPush):
        self.s = s
        self.vapid = Vapid02.from_file(str(s.vapid_key)) if s.vapid_key else None
        self.http = requests.Session()

    @property
    def public_key(self) -> str:
        if not self.vapid:
            return ""
        return b64urlencode(self.vapid.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))

    async def send(self, user: dict, title: str, body: str, path: str) -> tuple[list[str], list[str]]:
        """Gibt die erfolgreichen Wege und die abgemeldeten Geräte zurück."""
        jobs = {}
        if user["email"] and self.s.smtp_host:
            jobs["E-Mail"] = asyncio.to_thread(self.mail, user["email"], title, body, path)
        if self.vapid:
            for d in user["push"]:
                jobs[d["endpoint"]] = asyncio.to_thread(self.push, d, title, body, path)
        results = dict(zip(jobs, await asyncio.gather(*jobs.values(), return_exceptions=True)))
        good, gone = [], []
        for key, r in results.items():
            channel = "E-Mail" if key == "E-Mail" else "Push"
            if r is None:
                good.append(channel)
            else:
                log.error("%s an %r fehlgeschlagen: %s", channel, user["title"], r)
                if isinstance(r, WebPushException) and r.response is not None and r.response.status_code in (404, 410):
                    gone.append(key)
        return sorted(set(good)), gone

    def mail(self, to: str, title: str, body: str, path: str) -> None:
        m = EmailMessage()
        m["From"], m["To"] = self.s.smtp_from, to
        m["Subject"] = " ".join(f"[Wardmon] {title}".split())[:200]
        m["Date"], m["Message-ID"] = formatdate(localtime=False), make_msgid(domain="monitoring.local")
        m["Auto-Submitted"] = "auto-generated"
        m.set_content(f"{title}\n\n{body}\n\nAnsehen und bestätigen: {self.s.public_url}{path}\n")
        cls = smtplib.SMTP_SSL if self.s.smtp_tls == "tls" else smtplib.SMTP
        with cls(self.s.smtp_host, self.s.smtp_port, timeout=10) as c:
            if self.s.smtp_tls == "starttls":
                c.starttls(context=ssl.create_default_context())
            if self.s.smtp_user:
                c.login(self.s.smtp_user, self.s.smtp_password)
            c.send_message(m)

    def push(self, device: dict, title: str, body: str, path: str) -> None:
        # Der Push-Dienst nimmt höchstens 4 KB an.
        data = json.dumps({"title": title[:150], "body": body[:900], "path": path}, ensure_ascii=False)
        webpush({"endpoint": device["endpoint"], "keys": device["keys"]}, data, vapid_private_key=self.vapid,
                vapid_claims={"sub": self.s.public_url}, ttl=3600, timeout=10, headers={"Urgency": "high"},
                requests_session=self.http)


class Alerter:
    def __init__(self, s: Settings, icinga: Icinga):
        self.s, self.icinga = s, icinga
        self.sender = Sender(s)
        self.sent: dict[str, list[float]] = defaultdict(list)
        self.held: dict[str, list[Alert]] = defaultdict(list)
        self.timers: set[asyncio.Task] = set()
        self.lock = asyncio.Lock()

    # --- Empfänger: Icinga-User mit gleichem Namen wie das Login, Geräte in vars.push -----------------------------
    async def contacts(self, name: str | None = None) -> dict[str, dict]:
        query = {"filter": "user.name==u", "filter_vars": {"u": name}} if name else {}
        users = await self.icinga.objects("users", ["display_name", "email", "vars", "groups"], **query)
        return {u["name"]: {"title": u["attrs"]["display_name"], "email": u["attrs"]["email"],
                            "push": (u["attrs"]["vars"] or {}).get("push") or []} for u in users}

    async def stages(self) -> dict[str, dict]:
        groups = await self.icinga.objects("usergroups", ["vars"], filter="usergroup.name==g",
                                           filter_vars={"g": "alarmkette"})
        return dict(sorted(((groups[0]["attrs"]["vars"] or {}).get("stages") or {}).items())) if groups else {}

    async def save_devices(self, name: str, devices: list[dict]) -> None:
        await self.icinga.modify("users", name, {"vars.push": devices})

    async def add_device(self, name: str, label: str, sub: dict) -> None:
        async with self.lock:
            user = (await self.contacts(name)).get(name)
            if user is None:
                raise IcingaError(f"In der Alarmkette gibt es keinen Kontakt „{name}“")
            entry = {"label": label[:60], "added": int(time.time()), "endpoint": sub["endpoint"],
                     "keys": {k: sub["keys"][k] for k in ("p256dh", "auth")}}
            await self.save_devices(name, ([d for d in user["push"] if d["endpoint"] != sub["endpoint"]]
                                           + [entry])[-MAX_DEVICES:])

    async def remove_device(self, name: str, endpoint: str) -> None:
        async with self.lock:
            user = (await self.contacts(name)).get(name)
            if user:
                await self.save_devices(name, [d for d in user["push"] if d["endpoint"] != endpoint])

    # --- Versand -------------------------------------------------------------------------------------------------
    async def submit(self, name: str, alert: Alert) -> None:
        """Verschickt sofort oder sammelt. Schlägt der Sofortversand auf allen Wegen fehl, gibt es eine Ausnahme."""
        now = time.time()
        self.sent[name] = [t for t in self.sent[name] if now - t < WINDOW]
        if alert.type != "TEST" and (self.held[name] or len(self.sent[name]) >= BURST):
            self.held[name].append(alert)
            if len(self.held[name]) == 1:
                task = asyncio.create_task(self._flush_later(name))
                self.timers.add(task)
                task.add_done_callback(self.timers.discard)
            return
        self.sent[name].append(now)
        await self.deliver(name, [alert])

    async def _flush_later(self, name: str) -> None:
        with_delay = WINDOW
        for _ in range(5):
            await asyncio.sleep(with_delay)
            alerts, self.held[name] = self.held[name], []
            try:
                await self.deliver(name, alerts)
                return
            except (DeliveryError, IcingaError) as e:
                log.error("Sammelalarm an %r fehlgeschlagen, neuer Versuch: %s", name, e)
                self.held[name] = alerts + self.held[name]
        log.error("Sammelalarm an %r nach mehreren Versuchen verworfen", name)
        self.held[name] = []

    async def close(self) -> None:
        """Beim Beenden Gesammeltes noch verschicken."""
        for t in list(self.timers):
            t.cancel()
        for name, alerts in self.held.items():
            if alerts:
                try:
                    await asyncio.wait_for(self.deliver(name, alerts), 8)
                except Exception as e:
                    log.error("Sammelalarm an %r beim Beenden verloren: %s", name, e)

    async def deliver(self, name: str, alerts: list[Alert]) -> list[str]:
        user = (await self.contacts(name)).get(name)
        if not user:
            raise DeliveryError("Unbekannter Kontakt")
        if len(alerts) == 1:
            title, body, path = alerts[0].title, alerts[0].body, alerts[0].path
        else:
            title = f"{len(alerts)} weitere Meldungen"
            body = "\n".join(a.title for a in alerts[:40]) + ("\n…" if len(alerts) > 40 else "")
            path = "/problems"
        good, gone = await self.sender.send(user, title, body, path)
        for endpoint in gone:  # Gerät hat Push abgeschaltet oder die App gelöscht
            await self.remove_device(name, endpoint)
        if not good:
            raise DeliveryError("Kein Weg hat funktioniert, oder es ist keiner eingerichtet")
        log.info("Alarm an %r über %s: %s", name, ", ".join(good), title)
        return good
