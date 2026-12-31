"""What the devices do: how much they send and receive, and which names they look up.

Traffic is kept in memory, as bytes in each minute of a day and in each quarter of an
hour of two weeks. It is written to a file in the router's memory, so that it survives a
restart of the app, but not of the router: its flash memory wears out. The names are
AdGuard's own query log. The app keeps none of them, only how many there were.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
import urllib.parse
from array import array
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

ALL = "all"
TIERS = {"minute": (60, 1440, 2), "quarter": (900, 1344, 4)}  # seconds, how many, and what: received, sent, lookups, blocked
PAGE = 200  # lookups in one answer of AdGuard's
PAGES = 12  # at most, for one answer of this app's
ENOUGH = 50  # lines
BLOCKED = {"FilteredBlackList": "By a filter list", "FilteredBlockedService": "Blocked service", "FilteredParental": "Adult site",
           "FilteredSafeBrowsing": "Malware or scam", "FilteredInvalid": "By AdGuard"}


class Ring:
    """Sums for the last `size` steps of time."""

    def __init__(self, step: int, size: int, kinds: int):
        self.step, self.size, self.last = step, size, 0
        self.rows = [array("Q", bytes(8 * size)) for _ in range(kinds)]

    def add(self, now: float, amounts: list[int]) -> None:
        self.turn(now)
        for row, amount in zip(self.rows, amounts, strict=True):
            row[self.last % self.size] += amount

    def turn(self, now: float) -> None:
        at = int(now) // self.step
        for gone in range(max(self.last + 1, at - self.size + 1), at + 1):
            for row in self.rows:
                row[gone % self.size] = 0
        self.last = max(self.last, at)

    def show(self, now: float) -> list[list[int]]:
        """Oldest first; the last is the step that is running."""
        self.turn(now)
        cut = (self.last + 1) % self.size
        return [[*row[cut:], *row[:cut]] for row in self.rows]


class Traffic:
    """For each device, by its MAC address, and for all others together."""

    def __init__(self, path: Path):
        self.path, self.lock = path, threading.RLock()
        self.start()
        try:
            self.read(json.loads(path.read_text()))
        except FileNotFoundError:
            pass
        except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
            print(f"traffic: starting again: {exc!r}", file=sys.stderr, flush=True)
            self.start()

    def start(self) -> None:
        self.rings: dict[str, dict[str, Ring]] = {}
        self.rates: dict[str, list[float]] = {}  # bytes in a second, received and sent, the last time
        self.since = int(time.time())
        self.seen = time.time(), time.monotonic()
        self.counted: float | None = None  # up to when lookups were counted

    def of(self, who: str) -> dict[str, Ring]:
        if who not in self.rings:
            self.rings[who] = {name: Ring(*tier) for name, tier in TIERS.items()}
        return self.rings[who]

    def used(self, sums: dict[str, list[int]]) -> None:
        with self.lock:
            now, passed = time.time(), time.monotonic() - self.seen[1]
            if abs(now - self.seen[0] - passed) > 120:  # the router's clock was set
                self.start()
            self.seen = now, time.monotonic()
            self.rates = {who: [n / max(passed, 1) for n in both] for who, both in sums.items()}
            for who, both in sums.items():
                if any(both):
                    self.of(who)["minute"].add(now, both)
                    self.of(who)["quarter"].add(now, [*both, 0, 0])

    def looked_up(self, counts: dict[str, list[int]]) -> None:
        with self.lock:
            for who, both in counts.items():
                self.of(who)["quarter"].add(time.time(), [0, 0, *both])

    def forget(self, who: str) -> None:
        with self.lock:
            self.rings.pop(who, None)
            self.rates.pop(who, None)

    def show(self, who: str, tier: str) -> dict:
        now, (step, size, kinds) = time.time(), TIERS[tier]
        with self.lock:
            theirs = [r[tier].show(now) for w, r in self.rings.items() if who in (w, ALL)]
        rows = [[sum(column) for column in zip(*parts, strict=True)] for parts in zip(*theirs, strict=True)] or [[0] * size for _ in range(kinds)]
        end = int(now) // step + 1
        first = min(size - 1, max(0, size - (end - self.since // step)))  # before that, nothing was counted
        return {"step": step, "start": (end - size + first) * step, "since": self.since,
                **dict(zip(("down", "up", "lookups", "blocked"), (row[first:] for row in rows), strict=False))}

    def today(self, who: str) -> dict:
        """Since midnight, and now."""
        day = time.localtime()
        steps = (day.tm_hour * 60 + day.tm_min) // 15 + 1
        with self.lock:
            rows = [row[-steps:] for row in self.rings[who]["quarter"].show(time.time())] if who in self.rings else [[0]] * 4
            down, up = self.rates.get(who, (0, 0))
        return {"down": int(down), "up": int(up), "today": sum(rows[0]) + sum(rows[1]), "blocked": sum(rows[3])}

    def save(self) -> None:
        with self.lock:
            data = {"since": self.since, "counted": self.counted, "rings": {
                who: {name: [ring.last, *map(list, ring.rows)] for name, ring in rings.items()} for who, rings in self.rings.items()}}
        temporary = self.path.with_suffix(".new")
        temporary.write_text(json.dumps(data))
        temporary.replace(self.path)

    def read(self, data: dict) -> None:
        self.since, self.counted = int(data["since"]), data["counted"]
        for who, rings in data["rings"].items():
            for name, (last, *rows) in rings.items():
                ring = self.of(who)[name]
                if [len(row) for row in rows] != [ring.size] * len(ring.rows):
                    raise ValueError("another shape")
                ring.last, ring.rows = int(last), [array("Q", row) for row in rows]


# AdGuard's query log

def moment(entry: dict) -> float:
    return datetime.fromisoformat(entry["time"]).timestamp()


def client(entry: dict) -> str:
    """The name of the client in AdGuard, which it leaves out if it is set to hide addresses."""
    return (entry.get("client_info") or {}).get("name", "")


def blocked(entry: dict) -> str:
    """Why a lookup was blocked, or nothing."""
    if why := BLOCKED.get(entry["reason"]):
        return why
    if entry["reason"].startswith("NotFiltered") and any(a["value"] in ("0.0.0.0", "::") for a in entry.get("answer") or []):
        return "By the DNS service behind AdGuard"
    return ""


def count(ask: Callable[[str], dict], traffic: Traffic, owners: dict[str, str]) -> None:
    """Add the lookups since the last time to each device's numbers. `owners` has the key of each AdGuard client."""
    counts: dict[str, list[int]] = {}
    newest, older = None, ""
    for _ in range(PAGES):
        page = ask(f"querylog?limit={PAGE}&older_than={urllib.parse.quote(older)}")
        for entry in page["data"] or []:
            at = moment(entry)
            newest = newest or at
            if traffic.counted is None or at <= traffic.counted:
                break
            if who := owners.get(client(entry)):  # not the router itself
                both = counts.setdefault(who, [0, 0])
                both[0] += 1
                both[1] += bool(blocked(entry))
        else:
            if older := page["oldest"]:
                continue
        break
    traffic.counted = newest or traffic.counted or time.time()
    traffic.looked_up(counts)


def lookups(ask: Callable[[str], dict], name: str | None, older: str, only_blocked: bool, names: set[str], services: dict[str, dict]) -> dict:
    """Part of the log, newest first, of the AdGuard client `name` or of all `names`. One site
    looked up several times within a minute is one line. `older` is where to go on."""
    quote = urllib.parse.quote
    lines: dict[tuple, dict] = {}
    for _ in range(PAGES):
        page = ask(f"querylog?limit={PAGE}&older_than={quote(older)}" + (f"&search={quote(f'"{name}"')}" if name else ""))
        for entry in page["data"] or []:
            who = client(entry)
            if who not in ({name} if name else names):  # AdGuard's search finds a name in those of sites too
                continue
            why, at = blocked(entry), moment(entry)
            if only_blocked and not why:
                continue
            if entry["reason"] == "FilteredBlackList" and entry.get("rules"):
                rule = entry["rules"][0]
                if not rule["filter_list_id"]:  # all rules of profiles have a tag: see profiles.py
                    why = "By its profile" if "ctag=" in rule["text"] else "By a rule in AdGuard"
            elif entry["reason"] == "FilteredBlockedService":
                service = entry.get("service_name", "")
                why = f"Blocked service: {services.get(service, {}).get('name', service)}"
            site = entry["question"].get("unicode_name") or entry["question"]["name"]
            line = lines.setdefault((int(at) // 60, who, site, why), {"at": int(at), "site": site, "why": why, "times": 0, "who": who, "ip": entry["client"], "safe": entry["reason"] == "FilteredSafeSearch"})
            line["times"] += 1
        older = page["oldest"]
        if not older or len(lines) >= ENOUGH:
            break
    return {"lines": list(lines.values()), "older": older,
            "until": int(datetime.fromisoformat(older).timestamp()) if older else None}


def valid_cursor(text: str) -> bool:
    return bool(re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d))?", text))
