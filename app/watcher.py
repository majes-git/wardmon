"""Wächter: prüft die Zentralen von außen und alarmiert selbst, wenn eine ausfällt.

Läuft an einem anderen Standort als die Master. Je Instanz liegt ein Ordner mit instanz.json, watch-token und
vapid.pem in INSTANCES_DIR. Kontakte und Eskalationsstufen holt er laufend von der Zentrale und merkt sie sich für den
Ausfall. Aufruf: python -m app.watcher
"""
import asyncio
import json
import logging
import os
import socket
import ssl
import time
from pathlib import Path

import httpx

from .alerts import Sender
from .config import MailPush, smtp_from_env

log = logging.getLogger("watcher")
CERT_DAYS = 14


class Instance:
    def __init__(self, folder: Path, state_dir: Path, smtp: dict, fails: int):
        cfg = json.loads((folder / "instanz.json").read_text())
        self.domain, self.nodes = cfg["domain"], cfg["nodes"]
        self.port = cfg.get("port", 443)
        self.token = (folder / "watch-token").read_text().strip()
        ca = folder / "ca.pem"  # nur bei eigener CA nötig
        self.tls = ssl.create_default_context(cafile=str(ca) if ca.exists() else None)
        url = f"https://{self.domain}" + ("" if self.port == 443 else f":{self.port}")
        self.sender = Sender(MailPush(public_url=url, vapid_key=folder / "vapid.pem", **smtp))
        self.fails_needed = fails
        self.state_file = state_dir / f"{self.domain}.json"
        self.state = {"contacts": {}, "stages": {}, "fails": {}, "open": {}}
        if self.state_file.exists():
            self.state.update(json.loads(self.state_file.read_text()))

    def save(self) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.touch(mode=0o600)
        tmp.write_text(json.dumps(self.state))
        tmp.replace(self.state_file)

    async def ask(self, address: str) -> tuple[dict | None, str, int | None]:
        """Fragt einen Knoten direkt über seine IP. Ergebnis: Antwort, Fehlertext, Resttage des Zertifikats."""
        host = f"[{address}]" if ":" in address else address
        try:
            async with httpx.AsyncClient(verify=self.tls, trust_env=False, timeout=20) as c:
                async with c.stream("GET", f"https://{host}:{self.port}/internal/watch", extensions={
                        "sni_hostname": self.domain}, headers={"Host": self.domain, "X-Watch-Token": self.token}) as r:
                    cert = r.extensions["network_stream"].get_extra_info("ssl_object").getpeercert()
                    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
                    await r.aread()
            if r.status_code != 200:
                return None, f"antwortet mit HTTP {r.status_code}", days
            return r.json(), "", days
        except (httpx.HTTPError, ValueError) as e:
            return None, str(e) or type(e).__name__, None

    async def check(self) -> dict[str, str]:
        """Liefert die aktuellen Störungen als Schlüssel und Text."""
        answers = dict(zip(self.nodes, await asyncio.gather(*map(self.ask, self.nodes.values()))))
        found, alive, down_masters = {}, 0, set()
        for node, (data, error, days) in answers.items():
            if days is not None and days < CERT_DAYS:
                found["zertifikat"] = f"Das Zertifikat läuft in {days} Tagen ab"
            if data and data["contacts"]:
                self.state["contacts"], self.state["stages"] = data["contacts"], data["stages"] or {}
            if data and not data["stale"]:
                alive += 1
            if not data:
                found[f"knoten {node}"] = f"{node} antwortet nicht: {error}"
            elif data["node"] != node:  # Caddy hat ersatzweise den anderen Knoten gefragt
                found[f"knoten {node}"] = f"Die Web-UI auf {node} läuft nicht, der andere Knoten vertritt sie"
            elif data["stale"]:
                found[f"knoten {node}"] = f"Die Web-UI auf {node} zeigt veraltete Daten"
            if data:
                down_masters |= {m for m, up in data["masters"].items() if not up}
        for m in sorted(down_masters):
            if f"knoten {m}" not in found:
                found[f"icinga {m}"] = f"Icinga auf {m} antwortet nicht"
        if not alive:
            detail = "\n".join(v for k, v in found.items() if k != "zertifikat")
            return {"ausfall": f"Es wird nichts mehr überwacht.\n{detail}"}
        if not any(d and d["masters"] and any(d["masters"].values()) for d, _, _ in answers.values()):
            return {"ausfall": "Kein Icinga-Master läuft, es wird nichts mehr überwacht."}
        try:
            await asyncio.get_running_loop().getaddrinfo(self.domain, self.port, type=socket.SOCK_STREAM)
        except OSError:
            found["dns"] = f"{self.domain} lässt sich nicht auflösen"
        return found

    async def tell(self, names: list[str], title: str, body: str) -> bool:
        ok = False
        for name in names:
            if user := self.state["contacts"].get(name):
                ways, _ = await self.sender.send(user, title, body, "/")
                ok = ok or bool(ways)
                log.info("%s: %r an %r über %s", self.domain, title, name, ", ".join(ways) or "keinen Weg")
        return ok

    def title(self, key: str) -> str:
        return f"Monitoring {self.domain} ist ausgefallen" if key == "ausfall" else f"Monitoring {self.domain}: Störung"

    async def step(self, found: dict[str, str]) -> None:
        now, fails, open_ = time.time(), self.state["fails"], self.state["open"]
        self.state["fails"] = fails = {k: fails.get(k, 0) + 1 for k in found}
        for key, text in found.items():
            if fails[key] >= self.fails_needed and key not in open_:
                open_[key] = {"since": now, "text": text, "sent": {}}
            elif key in open_:
                open_[key]["text"] = text
        stages = sorted(self.state["stages"].items())
        for key, p in list(open_.items()):
            if key not in found:
                if "ausfall" in found:
                    continue  # Einzelstörungen erst nach dem Gesamtausfall neu bewerten
                told = {c for n, s in stages if n in p["sent"] for c in s["contacts"]}
                if not told or await self.tell(sorted(told), f"Behoben: {self.title(key)}", p["text"].split("\n")[0]):
                    del open_[key]
                continue
            first = stages[0][1]["after"] if stages else 0
            # Einzelstörungen lassen sich hier nicht bestätigen, deshalb eskaliert nur der Gesamtausfall.
            for n, s in stages if key == "ausfall" else stages[:1]:
                last = p["sent"].get(n)
                due = now - p["since"] >= s["after"] - first if last is None else \
                    s["repeat"] and now - last >= s["repeat"]
                if due and await self.tell(s["contacts"], self.title(key), p["text"]):
                    p["sent"][n] = now
        self.save()


async def online(references: list[str]) -> bool:
    """Ist der eigene Standort überhaupt im Netz? Sonst wäre jeder Befund falsch."""
    async def reach(ref: str) -> bool:
        host, _, port = ref.rpartition(":")
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host.strip("[]"), int(port)), 5)
            w.close()
            return True
        except (OSError, asyncio.TimeoutError):
            return False
    return any(await asyncio.gather(*map(reach, references)))


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    env = os.environ
    interval = float(env.get("CHECK_INTERVAL") or 30)
    references = [r.strip() for r in (env.get("REFERENCES") or "1.1.1.1:443,8.8.8.8:443,9.9.9.9:443").split(",")]
    folders = sorted(p.parent for p in Path(env.get("INSTANCES_DIR", "/instanzen")).glob("*/instanz.json"))
    if not folders:
        raise SystemExit("Keine Instanz eingerichtet")
    state = Path(env.get("STATE_DIR", "/state"))
    instances = [Instance(f, state, smtp_from_env(), int(env.get("FAILS") or 3)) for f in folders]
    log.info("Bewacht: %s", ", ".join(i.domain for i in instances))
    while True:
        start = time.monotonic()
        found = await asyncio.gather(*(i.check() for i in instances), return_exceptions=True)
        if any("ausfall" in f for f in found if isinstance(f, dict)) and not await online(references):
            log.warning("Eigener Standort ist offline, Befund verworfen")
        else:
            for i, f in zip(instances, found):
                try:
                    if isinstance(f, BaseException):
                        raise f
                    await i.step(f)
                except Exception:
                    log.exception("Prüfung von %s fehlgeschlagen", i.domain)
        (state / "alive").touch()
        await asyncio.sleep(max(1, interval - (time.monotonic() - start)))


if __name__ == "__main__":
    asyncio.run(main())
