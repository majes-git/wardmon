"""Hält einen periodisch aktualisierten Schnappschuss aller Hosts und Services im Speicher."""
import asyncio
import logging
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .icinga import CHECKABLE, Icinga, IcingaError

log = logging.getLogger("ui.store")
HOST_STATES = {0: "up", 1: "down"}
SERVICE_STATES = {0: "ok", 1: "warning", 2: "critical", 3: "unknown"}
SEVERITY = {"down": 0, "critical": 1, "unknown": 2, "warning": 3, "unreachable": 4, "pending": 5, "ok": 6, "up": 6}


@dataclass(slots=True)
class Item:
    host: str
    service: str | None
    title: str
    state: str
    hard: bool
    since: float
    last_check: float
    next_check: float
    output: str
    perfdata: list[str]
    acknowledged: bool
    in_downtime: bool
    suppressed: bool  # Ursache liegt an einem übergeordneten System
    groups: list[str]
    address: str
    attempt: str

    @property
    def problem(self) -> bool:
        return self.state not in ("ok", "up", "pending")

    @property
    def open(self) -> bool:
        return self.problem and self.hard and not (self.acknowledged or self.in_downtime or self.suppressed)

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


def make_item(obj: dict, down_hosts: set[str] | None = None) -> Item:
    a = obj["attrs"]
    is_service = down_hosts is not None
    host, _, service = obj["name"].partition("!")
    states = SERVICE_STATES if is_service else HOST_STATES
    state = states.get(int(a["state"]), "unknown")
    unreachable = not a["last_reachable"]
    if a["last_check"] <= 0:
        state, unreachable = "pending", False
    elif not is_service and state == "down" and unreachable:
        state = "unreachable"
    problem = state not in ("ok", "up", "pending")
    r = a["last_check_result"] or {}
    return Item(
        host=host, service=service or None, title=a["display_name"], state=state, hard=a["state_type"] == 1,
        since=a["last_state_change"], last_check=a["last_check"], next_check=a["next_check"],
        output=r.get("output", ""), perfdata=[str(p) for p in r.get("performance_data") or []],
        acknowledged=a["acknowledgement"] > 0, in_downtime=a["downtime_depth"] > 0,
        suppressed=problem and (unreachable or (is_service and host in down_hosts)),
        groups=a["groups"], address=a.get("address", ""),
        attempt=f"{int(a['check_attempt'])}/{int(a['max_check_attempts'])}")


@dataclass
class Snapshot:
    taken: float = 0
    hosts: dict[str, Item] = field(default_factory=dict)
    services: dict[tuple[str, str], Item] = field(default_factory=dict)
    by_host: dict[str, list[Item]] = field(default_factory=dict)
    downtimes: list[dict] = field(default_factory=list)
    groups: dict[str, str] = field(default_factory=dict)
    parents: dict[str, set[str]] = field(default_factory=dict)
    children: dict[str, set[str]] = field(default_factory=dict)

    def descendants(self, host: str) -> set[str]:
        seen: set[str] = set()
        todo = [host]
        while todo:
            for c in self.children.get(todo.pop(), ()):
                if c not in seen and c != host:
                    seen.add(c)
                    todo.append(c)
        return seen

    def items(self):
        yield from self.hosts.values()
        yield from self.services.values()

    def downtime_family(self, d: dict) -> list[dict]:
        """Die auf abhängige Hosts vererbten Wartungen: Icinga verknüpft sie nicht mit der ursprünglichen."""
        if d["service_name"]:
            return []
        below, key = self.descendants(d["host_name"]), _downtime_key(d)
        return [x for x in self.downtimes if x["host_name"] in below and _downtime_key(x) == key]

    def own_downtimes(self) -> list[tuple[dict, int]]:
        """Geplante Wartungen mit der Zahl abhängiger Hosts, ohne vererbte Einträge."""
        own = [d for d in self.downtimes if not d["parent"] and not d["triggered_by"]]
        families = {d["name"]: self.downtime_family(d) for d in own}
        inherited = {x["name"] for f in families.values() for x in f}
        return [(d, len({x["host_name"] for x in families[d["name"]]})) for d in own if d["name"] not in inherited]

    def problems(self, view: str = "open") -> list[Item]:
        tests = {
            "open": lambda i: i.open,
            "handled": lambda i: i.problem and (i.acknowledged or i.in_downtime) and not i.suppressed,
            "suppressed": lambda i: i.suppressed,
            "soft": lambda i: i.problem and not i.hard and not i.suppressed,
        }
        return sorted(filter(tests[view], self.items()), key=lambda i: (SEVERITY[i.state], -i.since, i.host))

    def summary(self) -> dict:
        groups = {}
        members = defaultdict(list)
        for h in self.hosts.values():
            for g in h.groups:
                members[g].append(h)
        for g, hosts in members.items():
            services = [s for h in hosts for s in self.by_host.get(h.host, [])]
            groups[g] = {"title": self.groups.get(g, g), "hosts": Counter(h.state for h in hosts),
                         "services": Counter("suppressed" if s.suppressed else s.state for s in services),
                         "open": sum(i.open for i in hosts) + sum(i.open for i in services)}
        return {"hosts": Counter(h.state for h in self.hosts.values()),
                "services": Counter("suppressed" if s.suppressed else s.state for s in self.services.values()),
                "groups": dict(sorted(groups.items()))}


def _downtime_key(d: dict) -> tuple:
    return d["author"], d["comment"], d["start_time"], d["end_time"]


class Store:
    def __init__(self, icinga: Icinga, interval: float):
        self.icinga = icinga
        self.interval = interval
        self.snap = Snapshot()
        self.error: str | None = None
        self.duration = 0.0
        self._lock = asyncio.Lock()

    @property
    def stale(self) -> bool:
        return time.time() - self.snap.taken > 3 * self.interval

    async def refresh(self) -> None:
        async with self._lock:
            start = time.time()
            get = self.icinga.objects
            hosts, services, downtimes, groups, deps = await asyncio.gather(
                get("hosts", CHECKABLE + ["address"]), get("services", CHECKABLE),
                get("downtimes", ["author", "comment", "start_time", "end_time", "host_name", "service_name", "triggered_by",
                                  "parent"]),
                get("hostgroups", ["display_name"]),
                get("dependencies", ["parent_host_name", "child_host_name", "child_service_name"]))
            # Umwandeln kostet bei 10000 Services spürbar CPU und darf Webanfragen nicht blockieren.
            self.snap = await asyncio.to_thread(build, start, hosts, services, downtimes, groups, deps)
            self.duration = time.time() - start
            if hosts and not (groups and deps):
                # Icinga meldet fehlende Rechte hier wie eine leere Liste.
                log.info("Keine Hostgruppen oder Abhängigkeiten sichtbar. Hat der API-Benutzer die Rechte "
                         "objects/query/HostGroup und objects/query/Dependency?")

    async def run(self) -> None:
        while True:
            try:
                await self.refresh()
                self.error = None
            except IcingaError as e:
                self.error = str(e)
                log.warning("Aktualisierung fehlgeschlagen: %s", e)
            except Exception:
                self.error = "Interner Fehler beim Aktualisieren"
                log.exception("Aktualisierung fehlgeschlagen")
            await asyncio.sleep(self.interval)


def build(taken, hosts, services, downtimes, groups, deps) -> Snapshot:
    snap = Snapshot(taken=taken)
    snap.hosts = {o["name"]: make_item(o) for o in hosts}
    parents, children = defaultdict(set), defaultdict(set)
    for d in deps:
        a = d["attrs"]
        if not a["child_service_name"] and a["parent_host_name"] != a["child_host_name"]:
            parents[a["child_host_name"]].add(a["parent_host_name"])
            children[a["parent_host_name"]].add(a["child_host_name"])
    snap.parents, snap.children = dict(parents), dict(children)
    # last_reachable stammt vom letzten Check. Fiel das übergeordnete System erst danach aus, hier nachziehen.
    for root in [n for n, h in snap.hosts.items() if h.state == "down" and h.hard]:
        for h in filter(None, map(snap.hosts.get, snap.descendants(root))):
            if h.state == "down":
                h.state, h.suppressed = "unreachable", True
    down = {n for n, h in snap.hosts.items() if h.state in ("down", "unreachable")}
    by_host = defaultdict(list)
    for o in services:
        item = make_item(o, down)
        snap.services[item.host, item.service] = item
        by_host[item.host].append(item)
    for items in by_host.values():
        items.sort(key=lambda i: (SEVERITY[i.state], i.title))
    snap.by_host = dict(by_host)
    snap.downtimes = sorted(({"name": d["name"], **d["attrs"]} for d in downtimes), key=lambda d: d["start_time"])
    snap.groups = {g["name"]: g["attrs"]["display_name"] for g in groups}
    return snap
