"""Lokale Benutzer, signierte Sitzungen (ohne Serverzustand) und API-Token.

Benutzer anlegen:  python -m app.auth users.json <name> <viewer|operator> [--token]
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from itsdangerous import BadSignature, URLSafeTimedSerializer

SESSION_MAX_AGE = 12 * 3600
ROLES = ("viewer", "operator")


@dataclass
class User:
    name: str
    role: str
    csrf: str = ""

    @property
    def can_act(self) -> bool:
        return self.role == "operator"


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 2**20)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(key).decode()}"


DUMMY_HASH = hash_password(secrets.token_hex(16))


def check_password(password: str, stored: str) -> bool:
    salt = base64.b64decode(stored.split("$")[0])
    return hmac.compare_digest(hash_password(password, salt), stored)


class Auth:
    def __init__(self, users_file: Path, secret: str):
        self.path = users_file
        self.signer = URLSafeTimedSerializer(secret, salt="session")

    def _users(self) -> dict:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def login(self, name: str, password: str) -> str | None:
        """Gibt den Sitzungswert zurück. Blockiert wegen scrypt, also im Thread aufrufen."""
        u = self._users().get(name)
        # Auch bei unbekanntem Namen rechnen, damit die Antwortzeit nichts verrät.
        ok = check_password(password, u["password"] if u else DUMMY_HASH)
        return self.signer.dumps({"u": name, "c": secrets.token_urlsafe(16)}) if u and ok else None

    def from_cookie(self, value: str | None) -> User | None:
        if not value:
            return None
        try:
            data = self.signer.loads(value, max_age=SESSION_MAX_AGE)
        except BadSignature:
            return None
        u = self._users().get(data["u"])
        return User(data["u"], u["role"], data["c"]) if u else None

    def from_token(self, token: str) -> User | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        for name, u in self._users().items():
            if u.get("token") and hmac.compare_digest(u["token"], digest):
                return User(name, u["role"])
        return None


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path)
    p.add_argument("name")
    p.add_argument("role", choices=ROLES)
    p.add_argument("--token", action="store_true", help="zusätzlich ein API-Token erzeugen")
    a = p.parse_args()
    users = json.loads(a.file.read_text()) if a.file.exists() else {}
    password = os.environ.get("NEW_PASSWORD") or getpass.getpass("Passwort: ")
    if len(password) < 10:
        p.error("Das Passwort braucht mindestens 10 Zeichen")
    users[a.name] = {"role": a.role, "password": hash_password(password)}
    if a.token:
        token = secrets.token_urlsafe(32)
        users[a.name]["token"] = hashlib.sha256(token.encode()).hexdigest()
        print("API-Token (wird nur jetzt angezeigt):", token)
    tmp = a.file.with_suffix(".tmp")
    tmp.touch(mode=0o600)
    tmp.write_text(json.dumps(users, indent=2))
    tmp.replace(a.file)


if __name__ == "__main__":
    main()
