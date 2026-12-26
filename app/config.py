"""Konfiguration ausschließlich über Umgebungsvariablen, damit alle Instanzen gleich laufen."""
import os
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo


def _secret(name: str) -> str:
    """Liest NAME oder den Inhalt der Datei in NAME_FILE."""
    if path := os.environ.get(f"{name}_FILE"):
        return Path(path).read_text().strip()
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"{name} oder {name}_FILE muss gesetzt sein")
    return value


def _optional(name: str) -> str:
    return _secret(name) if os.environ.get(name) or os.environ.get(f"{name}_FILE") else ""


@dataclass(kw_only=True)
class MailPush:
    """Einstellungen für den Versand, auch vom Wächter genutzt."""
    public_url: str = ""
    vapid_key: Path | None = None
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_tls: str = "starttls"
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = ""


def smtp_from_env() -> dict:
    env = os.environ
    tls = env.get("SMTP_TLS", "starttls")
    if tls not in ("starttls", "tls", "none"):
        raise RuntimeError("SMTP_TLS muss starttls, tls oder none sein")
    return {"smtp_host": env.get("SMTP_HOST", ""), "smtp_port": int(env.get("SMTP_PORT") or 587), "smtp_tls": tls,
            "smtp_user": env.get("SMTP_USER", ""), "smtp_password": _optional("SMTP_PASSWORD"),
            "smtp_from": env.get("SMTP_FROM", "")}


@dataclass(kw_only=True)
class Settings(MailPush):
    icinga_urls: list[str]
    icinga_user: str
    icinga_password: str = field(repr=False)
    icinga_ca: str
    session_secret: str = field(repr=False)
    users_file: Path
    poll_interval: float = 10.0
    cookie_secure: bool = True
    tz: ZoneInfo = ZoneInfo("Europe/Berlin")
    notify_token: str = field(default="", repr=False)
    push_extra_hosts: list[str] = field(default_factory=list)
    watch_token: str = field(default="", repr=False)
    node: str = ""
    gateway_url: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        secret = _secret("SESSION_SECRET")
        if len(secret) < 32:
            raise RuntimeError("SESSION_SECRET muss mindestens 32 Zeichen lang sein")
        return cls(
            icinga_urls=[u.strip().rstrip("/") for u in env["ICINGA_URLS"].split(",") if u.strip()],
            icinga_user=env.get("ICINGA_USER", "webui"),
            icinga_password=_secret("ICINGA_PASSWORD"),
            icinga_ca=env["ICINGA_CA"],
            session_secret=secret,
            users_file=Path(env.get("USERS_FILE", "users.json")),
            poll_interval=float(env.get("POLL_INTERVAL", "10")),
            cookie_secure=env.get("COOKIE_SECURE", "1") != "0",
            tz=ZoneInfo(env.get("DISPLAY_TZ", "Europe/Berlin")),
            public_url=env.get("PUBLIC_URL", "").rstrip("/"),
            notify_token=_optional("NOTIFY_TOKEN"),
            vapid_key=Path(env["VAPID_KEY_FILE"]) if env.get("VAPID_KEY_FILE") else None,
            push_extra_hosts=[h for h in env.get("PUSH_EXTRA_HOSTS", "").split(",") if h],
            watch_token=_optional("WATCH_TOKEN"),
            node=env.get("NODE_NAME", ""),
            gateway_url=env.get("GATEWAY_URL", ""),
            **smtp_from_env(),
        )
