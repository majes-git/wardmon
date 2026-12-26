"""Client für die Icinga-2-REST-API mit Failover über mehrere Master."""
import asyncio
import logging
import ssl
from urllib.parse import quote

import httpx

log = logging.getLogger("ui.icinga")


class IcingaError(Exception):
    pass


CHECKABLE = ["name", "display_name", "state", "state_type", "last_check", "last_check_result", "next_check",
             "last_state_change", "acknowledgement", "downtime_depth", "last_reachable", "groups",
             "check_attempt", "max_check_attempts"]


class Icinga:
    def __init__(self, urls: list[str], user: str, password: str, ca: str):
        self.urls = urls
        self.active = 0
        tls = ssl.create_default_context(cafile=ca)
        # Zertifikate der Icinga-CA haben keinen Authority Key Identifier, den Python ab 3.13 verlangt.
        # Kette und Hostname werden weiterhin geprüft.
        tls.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.http = httpx.AsyncClient(
            auth=(user, password), verify=tls, trust_env=False,
            timeout=httpx.Timeout(20, connect=3), headers={"Accept": "application/json"})

    async def close(self) -> None:
        await self.http.aclose()

    async def _post(self, path: str, body: dict, *, read: bool, method: str = "") -> list[dict]:
        headers = {"X-HTTP-Method-Override": "GET" if read else method or "POST"}
        error = None
        for i in range(len(self.urls)):
            n = (self.active + i) % len(self.urls)
            try:
                r = await self.http.post(f"{self.urls[n]}/v1/{path}", json=body, headers=headers)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                error = e
                continue
            except httpx.TransportError as e:
                error = e
                if read:
                    continue
                # Aktion könnte schon ausgeführt sein: nicht auf dem anderen Master wiederholen.
                raise IcingaError("Verbindung zu Icinga während der Aktion abgebrochen") from e
            if read and r.status_code >= 500:
                error = IcingaError(f"{self.urls[n]} antwortet mit {r.status_code}")
                continue
            self.active = n
            if r.status_code == 404:
                return []
            if r.status_code >= 400:
                try:
                    log.error("Icinga lehnt %s ab: %s", path, [x.get("errors") or x["status"] for x in r.json()["results"]])
                except (ValueError, KeyError):
                    log.error("Icinga lehnt %s ab: %s", path, r.text[:500])
                raise IcingaError(f"Icinga lehnt {path} ab (HTTP {r.status_code})")
            return r.json()["results"]
        raise IcingaError(f"Kein Icinga-Master erreichbar: {error}")

    async def objects(self, kind: str, attrs: list[str], **query) -> list[dict]:
        return await self._post(f"objects/{kind}", {"attrs": attrs, **query}, read=True)

    async def modify(self, kind: str, name: str, attrs: dict) -> None:
        self._check(await self._post(f"objects/{kind}/{quote(name, safe='')}", {"attrs": attrs}, read=False))

    async def create(self, kind: str, name: str, templates: list[str], attrs: dict) -> None:
        await self._post(f"objects/{kind}/{quote(name, safe='')}", {"templates": templates, "attrs": attrs}, read=False,
                         method="PUT")

    async def delete(self, kind: str, name: str) -> None:
        """Löscht ein Objekt mit allem, was daran hängt. Gibt es das Objekt nicht mehr, ist das kein Fehler."""
        await self._post(f"objects/{kind}/{quote(name, safe='')}", {"cascade": True}, read=False, method="DELETE")

    async def action(self, name: str, host: str, service: str | None = None, **params) -> int:
        # Direkt benannt statt gefiltert: Ein Filter liefe jedes Mal über alle Objekte.
        target = {"type": "Service", "service": f"{host}!{service}"} if service else {"type": "Host", "host": host}
        body = {**params, **target}
        return self._check(await self._post(f"actions/{name}", body, read=False))

    async def masters(self) -> dict[str, bool]:
        """Welche Master antworten gerade?"""
        async def up(url: str) -> bool:
            try:
                return (await self.http.get(f"{url}/v1/status/IcingaApplication", timeout=5)).status_code == 200
            except httpx.HTTPError:
                return False
        names = [httpx.URL(u).host for u in self.urls]
        return dict(zip(names, await asyncio.gather(*map(up, self.urls))))

    async def heartbeat(self, host: str, output: str) -> None:
        await self.action("process-check-result", host, exit_status=0, plugin_output=output)

    async def remove_downtime(self, name: str) -> int:
        return self._check(await self._post("actions/remove-downtime", {"downtime": name}, read=False))

    @staticmethod
    def _check(results: list[dict]) -> int:
        if not results:
            raise IcingaError("Objekt nicht gefunden")
        for r in results:
            if r.get("code", 200) >= 300:
                raise IcingaError(r.get("status", "Aktion fehlgeschlagen"))
        return len(results)
