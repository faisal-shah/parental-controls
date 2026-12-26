#!/usr/bin/env python3
"""Modes: put each device on a profile in AdGuard Home.

Runs next to AdGuard Home, outside the children's router. AdGuard does the
filtering; this program gives it the rules of each profile, and one client per
device with the profile's settings and the device's current addresses. If it
stops, AdGuard keeps the last ones. A device's "mode" is the id of the profile
it is on.

    server.py          run; settings come from the environment (README.md)
    server.py check    read profiles.json and say what is in it
    server.py remove   take this app's clients and rules out of AdGuard (remove.sh)

Needs Python 3.11 or later and nothing else.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import profiles
import updater

STATIC = Path(__file__).resolve().parent / "static"
KINDS = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
         ".woff2": "font/woff2", ".webmanifest": "application/manifest+json"}
# Read once: an update on disk must not reach the pages before the program restarts.
FILES = {f"/{path.relative_to(STATIC)}": (path.read_bytes(), KINDS[path.suffix])
         for path in sorted(STATIC.rglob("*")) if path.suffix in KINDS}
FILES |= {"/": FILES["/index.html"], "/setup": FILES["/setup.html"]}
VERSION = hashlib.sha256(b"".join(data for data, _ in FILES.values())).hexdigest()[:12]

OTHERS = "others"  # stands in for a MAC address: every device nobody has set up
OTHERS_NAME = "Everything else"
# AdGuard has a fixed set of client tags. The app gives one to each profile that
# has rules of its own, these first.
FIRST_TAGS = ("user_child", "user_regular", "user_admin")
RULES_START = "! Modes app: start. It rewrites these lines from profiles.json."
RULES_END = "! Modes app: end."
UPSTREAMS = {  # DNS services that block things themselves, in every mode
    "Cloudflare for Families": ("malware and adult sites", {
        "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"}),
    "Cloudflare, malware filter": ("malware", {
        "1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"}),
}
CODE_SECONDS = 600
CODE_TRIES = 10  # for each address
SESSION_SECONDS = 180 * 86400
LIST_LATE_SECONDS = 180
ADDRESS_SECONDS = 12 * 3600  # how long a device that left the router's list keeps its address
MAX_BODY = 512 * 1024
UPDATE_SECONDS = 900  # what modes-update.service may take
CLOCK_SECONDS = 600  # how long after a start to wait for a clock that is behind
CONNECTIONS = 20  # at once, for each address
CONNECTIONS_SIDE = 150  # and for each side of the children's router
CONNECTION_SECONDS = 60
HIDDEN_NAMES = 30  # more names than a router looks up for itself in a quarter of an hour


class UserError(Exception):
    """A problem to show to the person, with an HTTP status."""

    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


class Refused(UserError):
    """AdGuard is there, but does not accept this one thing."""


@dataclass(frozen=True)
class Config:
    adguard_url: str
    adguard_user: str
    adguard_password: str
    router: ipaddress.IPv4Address
    children_net: ipaddress.IPv4Network
    password: str
    state_file: Path
    listen: str
    port: int
    setup_host: str
    profiles_file: Path
    update_status: Path
    update_request: Path | None

    @classmethod
    def from_env(cls) -> Config:
        env = os.environ
        needed = ("ADGUARD_URL", "ADGUARD_USER", "ADGUARD_PASSWORD", "ROUTER_IP",
                  "CHILDREN_NET", "MODES_PASSWORD")
        missing = [name for name in needed if not env.get(name)]
        if missing:
            raise SystemExit(f"set {', '.join(missing)} in the environment")
        if len(env["MODES_PASSWORD"]) < 8:
            raise SystemExit("MODES_PASSWORD needs at least 8 characters")
        try:
            return cls(
                env["ADGUARD_URL"].rstrip("/"), env["ADGUARD_USER"], env["ADGUARD_PASSWORD"],
                ipaddress.IPv4Address(env["ROUTER_IP"]), ipaddress.IPv4Network(env["CHILDREN_NET"]),
                env["MODES_PASSWORD"],
                Path(env.get("STATE_DIRECTORY", ".")) / "modes.json",
                env.get("MODES_LISTEN", "0.0.0.0"), int(env.get("MODES_PORT", "80")),
                env.get("SETUP_HOST", "setup.home.arpa"),
                Path(env.get("PROFILES") or profiles.FILE),
                Path(env.get("MODES_UPDATE_STATUS") or updater.STATUS),
                Path(env["RUNTIME_DIRECTORY"]) / updater.REQUEST.name if "RUNTIME_DIRECTORY" in env else None)
        except ValueError as exc:
            raise SystemExit(f"bad setting: {exc}") from exc


PROTECTION_OFF = "AdGuard protection is switched off, so AdGuard blocks nothing on any device, whatever its profile. Switch it on again below."


def new_entry(mac: str, name: str, mode: str) -> dict:
    """A device. `until` and `then` are its timer. `since` is when its mode or
    schedule was last set: a scheduled change before that has nothing left to do.
    `resume` is the mode to go back to when its scheduled period ends."""
    return {"mac": mac, "name": name, "mode": mode, "until": None, "then": None,
            "schedule": [], "follows": True, "since": int(time.time()), "resume": None}


# A schedule is a list of changes in time order, each a minute of the day and a
# mode, or None where nothing is scheduled. The last one runs past midnight to
# the first.

def tidy(changes: list[dict]) -> list[dict]:
    """Leave out changes that change nothing."""
    kept = [c for i, c in enumerate(changes) if c["mode"] != changes[i - 1]["mode"]]
    if not kept and changes and changes[0]["mode"]:
        return [{"at": 0, "mode": changes[0]["mode"]}]
    return kept


def merge(own: list[dict], shared: list[dict]) -> list[dict]:
    """The device's own periods, and the shared schedule in between."""
    def mode_at(changes: list[dict], minute: int) -> str | None:
        return ([c["mode"] for c in changes if c["at"] <= minute] or [c["mode"] for c in changes] or [None])[-1]

    return tidy([{"at": at, "mode": mode_at(own, at) or mode_at(shared, at)}
                 for at in sorted({c["at"] for c in own + shared})])


def around(schedule: list[dict], now: float) -> tuple[tuple[int, str | None], list[tuple[int, str | None]]]:
    """The last change before `now`, and those of the day after it, in local time."""
    day = time.localtime(now)
    times = sorted(
        ((int(time.mktime((day.tm_year, day.tm_mon, day.tm_mday + offset, 0, c["at"], 0, 0, 0, -1))), c["mode"])
         for c in schedule for offset in (-1, 0, 1)), key=lambda t: t[0])
    return [t for t in times if t[0] <= now][-1], [t for t in times if t[0] > now]


def step(mode: str, resume: str | None, change: str | None) -> tuple[str, str | None]:
    """The mode and `resume` after a scheduled change."""
    if change:
        return change, resume or mode
    return resume or mode, None


class AdGuard:
    """AdGuard's API. It logs in once and keeps the session: AdGuard may take seconds
    to check a password, depending on how it was hashed, and would do so for each call."""

    def __init__(self, config: Config):
        self.url = config.adguard_url
        self.login = {"name": config.adguard_user, "password": config.adguard_password}
        self.session = ""

    def open(self, path: str, body: dict | None, timeout: int):
        return urllib.request.urlopen(urllib.request.Request(
            f"{self.url}/control/{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Cookie": self.session, "Content-Type": "application/json"}), timeout=timeout)

    def log_in(self) -> None:
        try:
            with self.open("login", self.login, 15) as reply:
                self.session = (reply.headers["Set-Cookie"] or "").partition(";")[0]
        except urllib.error.HTTPError as exc:
            raise UserError("AdGuard refused this app's login. If the name and password in /etc/modes.env are right, "
                            "wait 15 minutes: AdGuard locks out after five wrong tries", HTTPStatus.BAD_GATEWAY) from exc

    def call(self, path: str, body: dict | None = None):
        try:
            try:
                reply = self.open(path, body, 5)
            except urllib.error.HTTPError as exc:
                if exc.code not in (401, 403):
                    raise
                self.log_in()  # no session yet, or AdGuard ended it
                reply = self.open(path, body, 5)
            with reply:
                data = reply.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode(errors="replace").strip()
            raise Refused(f"AdGuard refused this: {detail}", HTTPStatus.BAD_GATEWAY) from exc
        except OSError as exc:
            reason = getattr(exc, "reason", exc)
            what = ("takes too long to answer" if isinstance(reason, TimeoutError)
                    else "is not running, though its machine is on" if isinstance(reason, ConnectionRefusedError)
                    else f"cannot be reached: {getattr(reason, 'strerror', None) or reason}")
            raise UserError(f"AdGuard at {self.url} {what}", HTTPStatus.BAD_GATEWAY) from exc
        return json.loads(data) if data[:1] in (b"{", b"[") else None

    def house(self) -> dict:
        """The global settings that a profile can follow or not."""
        return {"adult": self.call("parental/status")["enabled"],
                "malware": self.call("safebrowsing/status")["enabled"],
                "safe_search": self.call("safesearch/status")}


def clean_name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not 1 <= len(name) <= 40:
        raise UserError("Give a name of 1 to 40 letters")
    return name


class Modes:
    """The devices and their modes, and what AdGuard is told."""

    def __init__(self, config: Config, adguard: AdGuard, catalog: profiles.Profiles):
        self.config, self.adguard = config, adguard
        self.profiles, self.default = catalog.by_id, catalog.default
        self.services: dict[str, dict] | None = None  # AdGuard's, by id; asked for once
        self.lock = threading.RLock()
        self.pairing: dict | None = None
        self.problems: dict[str, str] = {}
        self.protection: dict | None = None  # AdGuard's main switch, as last seen; None while it does not answer
        self.conflicts: dict[str, str] = {}  # what other clients in AdGuard stand in the way of
        self.strays: dict[str, str] = {}  # other clients in AdGuard that decide for a device behind the router
        self.hidden: dict[str, str] = {}  # whether the router hides the devices from AdGuard
        self.started = time.monotonic()
        self.failed_logins: dict[str, list[float]] = {}
        self.state = {"devices": [], "others": new_entry(OTHERS, OTHERS_NAME, self.default), "schedules_on": True,
                      "schedule": [], "managed": [], "tags": {}, "rules": [], "sessions": {},
                      "hosts": {}, "hosts_at": 0, "note": None}
        self.stored = copy.deepcopy(self.state)  # what the file holds
        if config.state_file.exists():
            self.state.update(json.loads(config.state_file.read_text()))
            self.stored = copy.deepcopy(self.state)
            self.leave_missing_profiles()
        self.last_seen = self.state["hosts_at"]  # the clock cannot be before this

    def leave_missing_profiles(self) -> None:
        """Put the default where a profile is named that profiles.json no longer has."""
        def known(mode: str | None) -> str | None:
            return mode if mode is None or mode in self.profiles else self.default

        lost = {m for e in self.entries() for m in (e["mode"], e["then"], e["resume"])}
        lost |= {c["mode"] for owner in (*self.entries(), self.state) for c in owner["schedule"]}
        if lost := lost - {None, *self.profiles}:
            text = (f"This version has no profile {' or '.join(sorted(lost))}. Devices and schedules that used it are now on "
                    f"{self.profiles[self.default].name}. Going to another version does not bring that back: check them.")
            self.state["note"] = {"text": text, "until": int(time.time()) + 86400}
            print(text, file=sys.stderr, flush=True)
        for entry in self.entries():
            entry.update({k: known(entry[k]) for k in ("mode", "then", "resume")})
        for owner in (*self.entries(), self.state):
            owner["schedule"] = tidy([{**c, "mode": known(c["mode"])} for c in owner["schedule"]])

    # Storage

    def save(self) -> None:
        self.write(self.state)
        self.stored = copy.deepcopy(self.state)

    def announce(self, names: set[str]) -> None:
        """Note clients before adding them to AdGuard. Otherwise, after a crash or a
        refusal halfway, they would pass for made by hand and stay for ever."""
        if new := names - set(self.stored["managed"]):
            stored = {**self.stored, "managed": sorted(new | set(self.stored["managed"]))}
            self.write(stored)
            self.stored = stored

    def write(self, state: dict) -> None:
        path = self.config.state_file
        temporary = path.with_suffix(".new")
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(state, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        temporary.replace(path)

    @contextlib.contextmanager
    def change(self):
        """Change the state and AdGuard together, or neither. A conflict in AdGuard
        that was there before does not stand in the way of other changes."""
        with self.lock:
            before, known = copy.deepcopy(self.state), self.in_conflict()
            try:
                yield
                self.sync()
                if new := self.in_conflict().keys() - known.keys():
                    raise UserError(self.in_conflict()[min(new)])
                self.save()
            except Exception as exc:
                # What was already added to AdGuard is ours to take out again.
                before["managed"] = sorted({*before["managed"], *self.state["managed"]})
                self.state = before
                with contextlib.suppress(UserError, OSError):
                    self.sync()
                    self.save()
                if isinstance(exc, UserError) and exc.status == HTTPStatus.BAD_GATEWAY:
                    raise UserError(f"{exc}. Nothing was changed.", exc.status) from exc
                raise

    def in_conflict(self) -> dict[str, str]:
        return {d["mac"]: self.conflicts[d["name"]] for d in self.entries() if d["name"] in self.conflicts}

    # Finding things

    def device(self, mac: object) -> dict | None:
        mac = str(mac).lower()
        return next((d for d in self.state["devices"] if d["mac"] == mac), None)

    def entries(self) -> list[dict]:
        return [*self.state["devices"], self.state["others"]]

    def known_device(self, mac: object) -> dict:
        if mac == OTHERS:
            return self.state["others"]
        if device := self.device(mac):
            return device
        raise UserError("That device is no longer in the list. It may have been removed on another phone.", HTTPStatus.NOT_FOUND)

    def addresses(self) -> dict[str, list[str]]:
        """MAC -> IPv4 addresses in the children's network. An address that two
        devices claim belongs to neither, so it follows "Everything else"."""
        result: dict[str, list[str]] = {}
        for ip, macs in self.claims().items():
            if len(macs) == 1:
                result.setdefault(macs[0], []).append(ip)
        return result

    def claims(self) -> dict[str, list[str]]:
        """Address -> the MAC addresses the router knows for it."""
        claimed: dict[str, list[str]] = {}
        for mac, host in self.state["hosts"].items():
            for ip in host["ips"]:
                claimed.setdefault(ip, []).append(mac)
        return claimed

    def shared_addresses(self) -> dict[str, str]:
        found = {}
        for ip, macs in self.claims().items():
            if len(macs) > 1 and (names := [d["name"] for mac in macs if (d := self.device(mac))]):
                found[ip] = (f"{' and '.join(names)}: another device has the same address, {ip}, so it follows "
                             f"{OTHERS_NAME} for now.")
        return found

    def mac_of(self, ip: str) -> str | None:
        return next((mac for mac, ips in self.addresses().items() if ip in ips), None)

    # AdGuard

    def client(self, name: str, mode: str, ids: list[str], house: dict | None) -> dict:
        """The AdGuard client for a device. `house` is needed only for a profile
        that changes some of the global settings and follows the rest."""
        p = self.profiles[mode]
        data = {"name": name, "ids": sorted(ids), "upstreams": [],
                "tags": [self.state["tags"][mode]] if p.has_rules else [],
                "use_global_settings": p.follows, "filtering_enabled": p.lists,
                "use_global_blocked_services": p.services, "blocked_services": []}
        if not p.follows:
            now = self.settings(p, house)
            data |= {"parental_enabled": now["adult"], "safebrowsing_enabled": now["malware"],
                     "safe_search": now["safe_search"]}
        return data

    @staticmethod
    def settings(p: profiles.Profile, house: dict | None) -> dict:
        """What applies under a profile, in the form of AdGuard.house()."""
        def pick(own: bool | None, name: str) -> bool:
            return house[name] if own is None else own

        if p.safe_search is None:
            search = house["safe_search"]
        elif p.safe_search:
            engines = {k: v for k, v in house["safe_search"].items() if k != "enabled"}
            search = {**(engines if any(engines.values()) else dict.fromkeys(engines, True)), "enabled": True}
        else:
            search = {"enabled": False}
        return {"adult": pick(p.adult, "adult"), "malware": pick(p.malware, "malware"), "safe_search": search}

    def wanted(self) -> dict[str, dict]:
        now = self.addresses()
        partly = any(not p.follows and (None in (p.adult, p.malware, p.safe_search) or p.safe_search)
                     for p in self.profiles.values())
        house = self.adguard.house() if partly else None
        # Not the router: its own lookups, for the time and its lists, follow
        # AdGuard's settings whatever the profile here. So does every device as long
        # as the router hides them.
        clients = {OTHERS_NAME: self.client(OTHERS_NAME, self.state["others"]["mode"], [str(self.config.children_net)], house)}
        for d in self.state["devices"]:
            clients[d["name"]] = self.client(d["name"], d["mode"], [d["mac"], *now.get(d["mac"], [])], house)
        return clients

    def own_address(self) -> str:
        """The address this app answers on, as the children's router reaches it."""
        if not ipaddress.ip_address(self.config.listen).is_unspecified:
            return self.config.listen
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((str(self.config.router), 9))  # sends nothing; picks the way there
                return s.getsockname()[0]
        except OSError as exc:
            raise UserError(f"This app's machine has no way to the router: {exc.strerror}") from exc

    def give_tags(self, supported: list[str]) -> None:
        """A tag for each profile with rules. A profile keeps the one it has."""
        need = [p.id for p in self.profiles.values() if p.has_rules]
        tags = {k: v for k, v in self.state["tags"].items() if k in need and v in supported}
        free = [t for t in (*FIRST_TAGS, *sorted(supported)) if t in supported and t not in tags.values()]
        for profile in need:
            if profile not in tags:
                if not free:
                    raise UserError(f"AdGuard has tags for only {len(supported)} profiles with rules")
                tags[profile] = free[0]
                free = [t for t in free if t != free[0]]
        self.state["tags"] = tags

    def known_services(self) -> dict[str, dict]:
        if self.services is None:
            self.services = {s["id"]: s for s in self.adguard.call("blocked_services/all")["blocked_services"]}
        return self.services

    def write_rules(self) -> None:
        """Keep the setup page's name and the profiles' rules in AdGuard's custom
        rules, between two comment lines, and leave every other rule there alone."""
        services = ({k: s["rules"] for k, s in self.known_services().items()}
                    if any(p.block_services for p in self.profiles.values()) else {})
        ours = [f"||{self.config.setup_host}^$dnsrewrite=NOERROR;A;{self.own_address()}"]
        ours += [rule for p in self.profiles.values() if p.has_rules
                 for rule in p.rules(self.state["tags"][p.id], services)]
        self.put_rules([RULES_START, *ours, RULES_END])
        self.state["rules"] = ours

    def put_rules(self, block: list[str]) -> None:
        have = self.adguard.call("filtering/status")["user_rules"] or []
        start = have.index(RULES_START) if RULES_START in have else len(have)
        end = have.index(RULES_END, start) + 1 if RULES_END in have[start:] else start
        # A line of ours outside the block is left from an edit in AdGuard's page.
        strays = {*self.state["rules"], RULES_START, RULES_END}
        before, after = ([r for r in part if r not in strays] for part in (have[:start], have[end:]))
        want = [*before, *block, *after]
        if want != have:
            self.adguard.call("filtering/set_rules", {"rules": want})

    def leave_adguard(self) -> None:
        """Take out everything this app put into AdGuard, for remove.sh."""
        there = {c["name"] for c in self.adguard.call("clients")["clients"] or []}
        for name in sorted({*self.state["managed"], OTHERS_NAME} & there):
            self.adguard.call("clients/delete", {"name": name})
        self.put_rules([])

    def sync(self) -> None:
        """Make AdGuard's rules and clients match. Leaves what it did not create alone."""
        with self.lock:
            answer = self.adguard.call("clients")
            existing = {c["name"]: c for c in answer["clients"] or []}
            macs = {d["mac"] for d in self.state["devices"]}

            def ours(ids: set[str]) -> bool:
                """It has one of our devices and nothing but its addresses: left from
                before a rename, a restored backup or a new start."""
                return len(ids & macs) == 1 and all(re.fullmatch(r"[\d.]+", i) for i in ids - macs)

            managed = {name for name, c in existing.items() if name in self.state["managed"] or name == OTHERS_NAME
                       or ours({i.lower() for i in c["ids"]})}
            foreign = {name: c for name, c in existing.items() if name not in managed}
            taken = {t for c in foreign.values() for t in c["tags"] or []}  # our rules would catch those clients too
            self.give_tags([t for t in answer["supported_tags"] if t not in taken])
            self.write_rules()
            wanted, self.conflicts = self.without_conflicts(self.wanted(), foreign)
            self.strays = self.find_strays(foreign)
            self.state["managed"] = sorted(managed | wanted.keys())  # ours even if the rest fails
            self.announce(wanted.keys())
            for name in managed - wanted.keys():
                self.adguard.call("clients/delete", {"name": name})

            def put(what: str, name: str, data: dict) -> None:
                try:
                    self.adguard.call(f"clients/{what}", data)
                except Refused as exc:
                    self.conflicts.setdefault(name, f"{name}: {exc}")

            def same(name: str) -> bool:
                have, want = existing[name], wanted[name]
                return (sorted(i.lower() for i in have["ids"]) == want["ids"]
                        and (have["tags"] or []) == want["tags"] and not have["upstreams"]
                        and (want["use_global_blocked_services"] or not have["blocked_services"])
                        and all(have[k] == v for k, v in want.items() if type(v) is bool)
                        and all(have["safe_search"].get(k) == v for k, v in want.get("safe_search", {}).items()))

            changed = [n for n in wanted if n in existing and not same(n)]
            # An address may move from one device to another, and AdGuard refuses
            # two clients with the same one: first drop, then set.
            for name in changed:
                keep = [i for i in existing[name]["ids"] if i.lower() in wanted[name]["ids"]]
                if keep and len(keep) < len(existing[name]["ids"]):
                    put("update", name, {"name": name, "data": {**wanted[name], "ids": keep}})
            for name in changed:
                put("update", name, {"name": name, "data": wanted[name]})
            for name in wanted.keys() - existing.keys():
                put("add", name, wanted[name])
            self.state["managed"] = sorted(wanted)

    @staticmethod
    def without_conflicts(wanted: dict[str, dict], foreign: dict[str, dict]) -> tuple[dict[str, dict], dict[str, str]]:
        """Leave out what a client made by hand in AdGuard already has, and say so."""
        clients, conflicts = {}, {}
        holder = {i.lower(): name for name, c in foreign.items() for i in c["ids"]}
        for name, client in wanted.items():
            if name in foreign:
                conflicts[name] = f"AdGuard already has a client called {name}. Use another name, or remove it in AdGuard."
                continue
            if held := [i for i in client["ids"] if i in holder]:
                conflicts[name] = (f"In AdGuard, the client {holder[held[0]]} has the address {held[0]} and decides what it "
                                   f"may open, not {name} here. Remove that client in AdGuard.")
            if ids := [i for i in client["ids"] if i not in holder]:
                clients[name] = {**client, "ids": ids}
        return clients, conflicts

    def find_strays(self, foreign: dict[str, dict]) -> dict[str, str]:
        """Clients that this app did not make, for a device behind the router that
        nobody set up here, or for the router itself. One for a wider network
        decides nothing here, because AdGuard takes the narrowest that fits."""
        found, ours = {}, [i for d in self.state["devices"] for i in (d["mac"], *self.addresses().get(d["mac"], []))]
        for name, client in foreign.items():
            for i in map(str.lower, client["ids"]):
                try:
                    net = ipaddress.ip_network(i, strict=False)
                except ValueError:
                    continue
                if net == ipaddress.ip_network(self.config.router):
                    found[f"client {name}"] = (f"In AdGuard, the client {name} is the children's router. Once apply.sh has run there, what this "
                                               "client blocks no longer applies to the devices behind the router. First set that on AdGuard's own "
                                               "pages, for all devices, then remove the client.")
                elif net.version == 4 and net.subnet_of(self.config.children_net) and net != self.config.children_net and i not in ours:
                    found[f"client {name}"] = (f"In AdGuard, the client {name} decides what {i} may open, not this page. "
                                               "To change that, first set up here what it is for, each device on the profile it should have. "
                                               "Then remove the client in AdGuard: Settings > Client settings.")
        return found

    def explain(self) -> dict:
        """What each profile does now: its own settings, and AdGuard's where it
        follows them."""
        call = self.adguard.call
        lists, services, house = call("filtering/status"), call("blocked_services/get"), self.adguard.house()
        upstream = call("dns_info")["upstream_dns"]
        known = next(((name, blocks) for name, (blocks, servers) in UPSTREAMS.items()
                      if upstream and set(upstream) <= servers), None)
        ours = {*self.state["rules"], RULES_START, RULES_END}
        own_rules = [r for r in lists["user_rules"] or [] if r and r not in ours and not r.startswith(("!", "#"))]
        # AdGuard answers these before it looks at a profile's rules. "A", "AAAA" and the name itself stand for the real answer, which it does check.
        rewrites = [w for w in call("rewrite/list") or [] if w["enabled"] and w["answer"] not in ("A", "AAAA", "0.0.0.0", "::", w["domain"])] \
            if call("rewrite/settings")["enabled"] else []

        def opens(rule: str) -> bool:
            how = rule.rpartition("$")[2] if "$" in rule else ""
            if "dnsrewrite" in how:
                return not rule.startswith("@@") and not re.search(r"[=;](0\.0\.0\.0|::)(,|$)|NXDOMAIN|REFUSED|SERVFAIL", how)
            return rule.startswith("@@") and "important" in how

        def named(ids: list[str]) -> list[str]:
            return sorted((self.known_services().get(i, {}).get("name", i) for i in ids), key=str.casefold)

        def effect(p: profiles.Profile) -> dict:
            now = self.settings(p, house)
            search = now["safe_search"]
            return {**p.look(), "lists": p.lists, "services": p.services, "adult": now["adult"], "malware": now["malware"],
                    "only": None if p.only is None else [{"name": s.name, "domains": s.domains} for s in p.only],
                    "block_sites": p.block_sites, "block_services": named(p.block_services),
                    "safe_search": [k for k, on in search.items() if on and k != "enabled"] if search["enabled"] else []}

        return {
            "default": self.state["others"]["mode"], "profiles": [effect(p) for p in self.profiles.values()],
            "lists": [{"name": f["name"], "rules": f["rules_count"]} for f in lists["filters"] or []
                      if f["enabled"] and lists["enabled"]],
            "own_rules": len([r for r in own_rules if not r.startswith("@@")]), "filtering": lists["enabled"], "protection": call("status")["protection_enabled"],
            # What opens a site that a profile's own rules block
            "opens": [*filter(opens, own_rules), *(f"{w['domain']} → {w['answer']}" for w in rewrites),
                      *(f["name"] for f in lists["whitelist_filters"] or [] if f["enabled"])] if lists["enabled"] else [],
            "services": named(services["ids"] or []), "services_pause": len(services["schedule"]) > 1,
            "upstream": {"name": known[0] if known else ", ".join(upstream), "blocks": known and known[1]}}

    def adguard_problems(self) -> dict[str, str]:
        """Reasons why AdGuard would not do what the profiles say."""
        problems = {}
        self.look_at_protection()
        if not self.protection["on"]:
            problems["protection"] = PROTECTION_OFF
        elif not self.adguard.call("filtering/status")["enabled"]:
            problems["filtering"] = ("AdGuard's filtering is switched off, so no list and no profile's own rule works. "
                                     "In AdGuard, open Settings > General settings and switch on the blocking with filters.")
        if unknown := {s for p in self.profiles.values() for s in p.block_services} - (self.services or {}).keys():
            problems["services"] = f"AdGuard knows no service called {', '.join(sorted(unknown))}, so no profile blocks it"
        return problems

    def look_for_devices(self) -> None:
        """AdGuard must see each device's own address. Before the router is changed,
        or after that is undone, all lookups come from the router and no profile
        has any effect."""
        names, since = set(), time.time() - 900
        for entry in self.adguard.call("querylog?limit=500")["data"] or []:
            if datetime.fromisoformat(re.sub(r"\.\d+", "", entry["time"])).timestamp() < since:
                break
            with contextlib.suppress(ValueError):
                ip = ipaddress.ip_address(entry["client"])
                if ip in self.config.children_net:
                    self.hidden = {}
                    return
                if ip == self.config.router:
                    names.add(entry["question"]["name"])
        if len(names) > HIDDEN_NAMES:
            self.hidden = {"hidden": "No profile has any effect now: the children's router hides its devices from AdGuard. Its settings "
                                     "are not made, or were undone. Run apply.sh on the router, as router/README.md says."}

    def look_at_protection(self) -> None:
        status = self.adguard.call("status")
        rest = status["protection_disabled_duration"] / 1000
        self.protection = {"on": status["protection_enabled"], "until": int(time.time() + rest) if rest else None}

    def set_protection(self, on: bool, minutes: object) -> None:
        """AdGuard's main switch, the same as on its own page. AdGuard itself
        switches it on again after `minutes`."""
        body = {"enabled": on}
        if minutes is not None:
            if on or not 1 <= float(minutes) <= 1440:
                raise UserError("Choose a time of at most a day")
            body["duration"] = int(float(minutes) * 60_000)
        with self.lock:
            try:
                self.adguard.call("protection", body)
            finally:  # it may have been switched although no answer came
                self.look_at_protection()
                self.problems.pop("protection", None)
                if not self.protection["on"]:
                    self.problems["protection"] = PROTECTION_OFF

    # The clock

    def schedule_of(self, device: dict) -> list[dict]:
        """What the device follows now: its own periods, then the shared ones."""
        if not self.state["schedules_on"] or not device["follows"]:
            return []
        return merge(device["schedule"], [] if device["mac"] == OTHERS else self.state["schedule"])

    def in_period(self, device: dict) -> bool:
        schedule = self.schedule_of(device)
        return bool(schedule) and around(schedule, time.time())[0][1] is not None

    def next_change(self, device: dict) -> dict | None:
        """What changes the current mode next: its timer or its schedule."""
        ends = [(device["until"], device["then"])] if device["until"] else []
        if schedule := self.schedule_of(device):
            base, resume = device["then"] or device["mode"], device["resume"]
            for at, change in around(schedule, time.time())[1]:
                mode, resume = step(base, resume, change)
                if mode != device["mode"]:
                    ends.append((at, mode))
                    break
        return dict(zip(("at", "mode"), min(ends), strict=True)) if ends else None

    def tick(self, full: bool) -> None:
        """End timers and make scheduled changes. With `full`, also repair AdGuard
        and look for problems. A schedule acts once, at each change: a mode set by
        hand later stays until the next change."""
        now = time.time()
        with self.lock:
            # A machine may start with its clock behind. What is decided by that
            # clock would be decided again once it is right.
            waits = now < self.last_seen - 3600 and time.monotonic() < self.started + CLOCK_SECONDS
            timed = [] if waits else self.entries()
            for device in timed:
                if device["since"] > now + 3600:  # set while the clock was far ahead
                    device["since"] = int(now)
            due = [d for d in timed if d["until"] and d["until"] <= now]
            for device in due:
                device.update(mode=device["then"], until=None, then=None)
            for device in timed:
                if schedule := self.schedule_of(device):
                    at, change = around(schedule, now)[0]
                    if at > device["since"]:
                        mode, resume = step(device["then"] or device["mode"], device["resume"], change)
                        device.update(mode=mode, resume=resume, until=None, then=None, since=int(now))
                        due.append(device)
            if not due and not full:
                return
            problems = {}
            try:
                self.sync()
                self.look_for_devices()
                problems |= self.conflicts | self.strays | self.hidden | self.shared_addresses() | self.adguard_problems()
            except UserError as exc:
                problems["adguard"] = (f"{exc}. AdGuard keeps the last profiles. If this stays, restart AdGuard's machine, "
                                       "and compare its address and login with /etc/modes.env.")
                self.protection = None
            except Exception as exc:  # a mistake in this program: show it, and keep the clock alive
                print(f"clock: {exc!r}", file=sys.stderr, flush=True)
                problems["app"] = f"Something in this app went wrong: {exc!r}. AdGuard keeps the last profiles."
            try:
                self.save()
            except OSError as exc:
                problems["disk"] = (f"The app cannot save anything: {exc.strerror}. No profile can be switched until it can. If its disk is "
                                    "full, make it larger in Proxmox: the app's container > Resources > Root Disk > Resize.")
            if waits:
                problems["clock"] = "The clock of the app's machine is behind. Timers and schedules wait until it is right."
            if (note := self.state["note"]) and note["until"] > now:
                problems["note"] = note["text"]
            age = now - self.state["hosts_at"]
            if not self.state["hosts_at"]:
                problems["router"] = ("The router has not sent its device list yet. It does so every minute once its scheduled task is "
                                      "there: System > Scheduled Tasks on the router, see router/README.md.")
            elif age > LIST_LATE_SECONDS:
                problems["router"] = (f"The router last sent its device list {int(age // 60)} minutes "
                                      "ago. Until it does, a device that gets another address may have the wrong profile. "
                                      "If this stays, restart the router.")
            for text in problems.keys() - self.problems.keys():
                print(problems[text], file=sys.stderr, flush=True)
            self.problems = problems

    def run_clock(self) -> None:
        beat = 0
        while True:
            try:
                self.tick(full=beat % 30 == 0)
            except Exception as exc:  # keep the clock alive
                print(f"clock: {exc!r}", file=sys.stderr, flush=True)
            beat += 1
            time.sleep(1)

    # The router's list

    def take_hosts(self, hints: object) -> None:
        if not isinstance(hints, dict):
            raise UserError("expected the router's host list")
        hosts, now = {}, int(time.time())
        for mac, hint in hints.items():
            if not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac) or not isinstance(hint, dict):
                continue
            ips = []
            for text in hint.get("ipaddrs") or []:
                with contextlib.suppress(ValueError):
                    ip = ipaddress.IPv4Address(text)
                    if ip in self.config.children_net:
                        ips.append(str(ip))
            name = str(hint.get("name") or "").split(".")[0][:40]
            hosts[mac.lower()] = {"ips": sorted(ips), "name": name, "seen": now if ips else 0}
        with self.lock:
            # A router that has just started, or a device that sleeps, is no reason
            # to take a device's profile away: it keeps its address for a while.
            before, claimed = self.state["hosts"], {ip for host in hosts.values() for ip in host["ips"]}
            for mac, host in before.items():
                left = [ip for ip in host["ips"] if ip not in claimed]
                seen = min(host.get("seen", now), now)
                if left and seen > now - ADDRESS_SECONDS and not hosts.get(mac, {}).get("ips"):
                    hosts[mac] = {"ips": left, "name": hosts.get(mac, host)["name"], "seen": seen}

            def places(of: dict) -> dict:
                return {mac: (host["ips"], host["name"]) for mac, host in of.items()}

            moved = places(hosts) != places(before)
            self.state["hosts"], self.state["hosts_at"] = hosts, now
            self.problems.pop("router", None)
            if moved:
                self.save()
                self.sync()

    # What the parent does

    def set_modes(self, changes: object) -> None:
        if not isinstance(changes, list) or not changes:
            raise UserError("nothing to change")
        with self.change():
            for item in changes:
                device = self.known_device(item.get("mac"))
                mode, then = item.get("mode"), item.get("then")
                if mode not in self.profiles or then not in (None, *self.profiles):
                    raise UserError("That profile is no longer there. Open this page again.")
                until = None
                if item.get("minutes") is not None:
                    until = time.time() + 60 * float(item["minutes"])
                elif item.get("until") is not None:
                    until = float(item["until"])
                if until is not None and not time.time() < until < time.time() + 7 * 86400:
                    raise UserError("The end time must be within the next 7 days")
                if until is not None and then is None:
                    then = device["mode"] if device["mode"] != mode else next(
                        i for i in (self.default, *self.profiles) if i != mode)
                device.update(mode=mode, until=until and int(until), then=until and then,
                              since=int(time.time()))
                if not self.in_period(device):
                    device["resume"] = None  # chosen by hand, with no period to end

    def set_schedule(self, data: dict) -> None:
        """Set a device's own schedule, or the shared one. It acts from its next
        change on."""
        changes = data["changes"]
        times = [c["at"] for c in changes]
        if (len(set(times)) != len(times) or any(type(t) is not int or not 0 <= t < 1440 for t in times)
                or any(c["mode"] not in (None, *self.profiles) for c in changes)):
            raise UserError("Each change needs a time of its own and a mode")
        clean = tidy(sorted(({"at": c["at"], "mode": c["mode"]} for c in changes), key=lambda c: c["at"]))
        with self.change():
            if data["mac"] == "all":
                self.state["schedule"] = clean
                touched = self.state["devices"]
            else:
                device = self.known_device(data["mac"])
                device.update(schedule=clean, follows=bool(data["follows"]))
                touched = [device]
            self.start_afresh(touched)

    def switch_schedules(self, on: bool) -> None:
        with self.change():
            self.state["schedules_on"] = on
            self.start_afresh(self.entries())

    def start_afresh(self, devices: list[dict]) -> None:
        """After a schedule is edited or switched, only its later changes count. The
        exception is a period that a device was in and that is now over or gone: it
        ends. With schedules off nothing ends, and `resume` waits."""
        for device in devices:
            device["since"] = int(time.time())
            if device["resume"] and self.state["schedules_on"] and device["follows"] and not self.in_period(device):
                device["then" if device["until"] else "mode"] = device["resume"]
                device["resume"] = None

    def put_device(self, data: dict) -> None:
        """Set a device up, or rename it."""
        mac = str(data.get("mac", "")).lower()
        with self.change():
            device, name = self.device(mac), clean_name(data.get("name"))
            taken = {d["name"].casefold() for d in self.state["devices"] if d is not device}
            if name.casefold() in taken | {OTHERS_NAME.casefold()}:
                raise UserError(f"There is already a device called {name}")
            if device:
                device["name"] = name
            elif mac in self.state["hosts"]:
                mode = data.get("mode", self.default)
                if mode not in self.profiles:
                    raise UserError("That profile is no longer there. Open this page again.")
                self.state["devices"].append(new_entry(mac, name, mode))
            else:
                raise UserError("The router's list does not have that device now. Connect it to the children's Wi-Fi and try again in a minute.", HTTPStatus.NOT_FOUND)
        if self.pairing and self.pairing["mac"] == mac:
            self.pairing = None

    def remove_device(self, mac: object) -> None:
        with self.change():
            if mac == OTHERS:
                raise UserError("This one stays")
            self.state["devices"].remove(self.known_device(mac))

    # Pairing

    def start_pairing(self) -> None:
        with self.lock:
            self.pairing = {"code": f"{secrets.randbelow(10**6):06}", "ip": None, "mac": None,
                            "ends": int(time.time()) + CODE_SECONDS, "tries": {}}

    def current_pairing(self) -> dict | None:
        if self.pairing and self.pairing["ends"] < time.time():
            self.pairing = None
        if self.pairing and self.pairing["ip"] and not self.pairing["mac"]:
            # Only from the router's latest list, which may come later: an address
            # kept for a device that sleeps may be another's by now.
            mac = self.mac_of(self.pairing["ip"])
            if mac and self.state["hosts"][mac].get("seen") == self.state["hosts_at"]:
                self.pairing["mac"] = mac
        return self.pairing

    def claim(self, ip: str, code: object) -> None:
        with self.lock:
            if ip == str(self.config.router):
                raise UserError("The router hides which device this is. Make the router's settings first, "
                                "or tap Set up beside the device in the app")
            if ipaddress.ip_address(ip) not in self.config.children_net:
                raise UserError("Open this page on the device you are setting up, "
                                "connected to the children's network")
            pairing = self.current_pairing()
            if not pairing or pairing["ip"]:
                raise UserError("No code is waiting. Ask for a new one.")
            tries = pairing["tries"][ip] = pairing["tries"].get(ip, 0) + 1
            if tries > CODE_TRIES:
                raise UserError("Too many wrong codes from this device. Ask for a new one.", HTTPStatus.TOO_MANY_REQUESTS)
            if not hmac.compare_digest(pairing["code"], re.sub(r"\D", "", str(code))):
                raise UserError("That is not the code. Check it and try again.")
            pairing["ip"] = ip

    # Logging in

    def log_in(self, ip: str, password: object) -> str:
        now = time.time()
        with self.lock:
            recent = [t for t in self.failed_logins.get(ip, []) if t > now - 300]
            if len(recent) >= 8:
                raise UserError("Too many tries. Wait five minutes.", HTTPStatus.TOO_MANY_REQUESTS)
            self.failed_logins[ip] = [*recent, now]
        if not hmac.compare_digest(str(password).encode(), self.config.password.encode()):
            raise UserError("That password is not right", HTTPStatus.UNAUTHORIZED)
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.failed_logins.pop(ip, None)
            sessions = self.state["sessions"]
            for key in [k for k, ends in sessions.items() if ends < now]:
                del sessions[key]
            sessions[self.session(token)] = int(now + SESSION_SECONDS)
            with contextlib.suppress(OSError):  # a full disk must not keep anyone out
                self.save()
        return token

    def logged_in(self, token: str) -> bool:
        return self.state["sessions"].get(self.session(token), 0) > time.time()

    def session(self, token: str) -> str:
        """What is kept of a session. With another password, none is valid."""
        return hmac.new(self.config.password.encode(), token.encode(), "sha256").hexdigest()

    def log_out(self, token: str) -> None:
        with self.lock:
            self.state["sessions"].pop(self.session(token), None)
            self.save()

    # Updates, which another program makes: see updater.py

    def updates(self) -> dict | None:
        """The installed version and the others, or None if install.sh was not used."""
        request, status = self.config.update_request, self.config.update_status
        if not request or not status.exists():
            return None
        try:
            found = json.loads(status.read_text())
        except ValueError:
            return None  # damaged; the updater writes a new one
        if not found["installed"]:
            return None  # the first installation has not succeeded yet
        doing = found["doing"]
        return {**found, "busy": request.exists() or bool(doing and doing["since"] > time.time() - UPDATE_SECONDS)}

    def ask_updater(self, data: dict) -> None:
        now = self.updates()
        if not now:
            raise UserError("This app was not installed with install.sh, so it cannot update itself")
        if now["busy"]:
            raise UserError("The updater is still busy. Try again in a minute.", HTTPStatus.CONFLICT)
        wanted = {"check": {}, "auto": {"on": bool(data.get("on"))}, "to": {"hash": str(data.get("hash"))}}
        if data.get("do") not in wanted:
            raise UserError("no such request")
        request = self.config.update_request
        temporary = request.with_suffix(".new")
        temporary.write_text(json.dumps({"do": data["do"], **wanted[data["do"]]}))
        temporary.replace(request)

    # What the pages show

    def view(self) -> dict:
        updates = self.updates()
        with self.lock:
            now = self.addresses()
            hosts = self.state["hosts"]
            devices = [{**d, "ip": next(iter(now.get(d["mac"], [])), None), "next": self.next_change(d),
                        "day": self.schedule_of(d)} for d in self.entries()]
            strangers = [{"mac": mac, "ip": now[mac][0], "name": hosts[mac]["name"]}
                         for mac in hosts if not self.device(mac) and now.get(mac)
                         and str(self.config.children_net[1]) not in now[mac]]
            pairing = self.current_pairing()
            if pairing:
                pairing = {k: pairing[k] for k in ("code", "ip", "mac", "ends")}
                pairing["host_name"] = hosts.get(pairing["mac"], {}).get("name", "")
            return {"version": VERSION, "profiles": [p.look() for p in self.profiles.values()],
                    "default": self.default, "devices": devices[:-1], "others": devices[-1], "schedules_on": self.state["schedules_on"],
                    "schedule": self.state["schedule"],
                    "clock": time.localtime().tm_hour * 60 + time.localtime().tm_min, "strangers": strangers,
                    "pairing": pairing, "problems": list(self.problems.values()),
                    "setup_url": self.setup_url(), "protection": self.protection,
                    "installed": updates and {**updates["installed"], "newer": len(updates["newer"])}}

    def setup_url(self) -> str:
        """Where a new device enters its code. The name is one of our rules, which
        do nothing for a profile without lists."""
        port = "" if self.config.port == 80 else f":{self.config.port}"
        if not self.profiles[self.state["others"]["mode"]].lists or not (self.protection or {}).get("on") or "filtering" in self.problems:
            with contextlib.suppress(UserError):
                return f"http://{self.own_address()}{port}/setup"
        return f"http://{self.config.setup_host}{port}"

    def device_view(self, ip: str) -> dict:
        """What a device may see about itself: its name, profile and timer."""
        with self.lock:
            mac = self.mac_of(ip)
            device = self.device(mac) if mac else None
            if not device:
                pairing = self.current_pairing()
                return {"known": False, "waiting": bool(pairing and pairing["ip"] == ip)}
            after = self.next_change(device)
            return {"known": True, "name": device["name"], "profile": self.profiles[device["mode"]].look(),
                    "next": after and {"at": after["at"], "name": self.profiles[after["mode"]].name}}


class Handler(BaseHTTPRequestHandler):
    modes: Modes  # set in main()
    server_version = "modes"
    sys_version = ""
    timeout = 20

    def log_message(self, *args) -> None:  # no log of who opened what
        pass

    def send(self, status: int, body: bytes, kind: str, cookie: str | None = None,
             cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def reply(self, data: dict, status: int = 200, cookie: str | None = None) -> None:
        self.send(status, json.dumps(data).encode(), "application/json", cookie)

    @property
    def token(self) -> str:
        found = re.search(r"(?:^|;\s*)modes=([\w-]+)", self.headers.get("Cookie", ""))
        return found[1] if found else ""

    def body(self) -> object:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = self.chunks()  # OpenWrt's uclient-fetch sends no length
        else:
            data = self.rfile.read(self.within(int(self.headers.get("Content-Length") or 0)))
        try:
            return json.loads(data)
        except ValueError as exc:
            raise UserError("that is not JSON") from exc

    def within(self, length: int) -> int:
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            raise UserError("too much data", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        return length

    def chunks(self) -> bytes:
        data = b""
        while size := int(self.rfile.readline(20).split(b";")[0], 16):
            self.within(len(data) + self.within(size))
            data += self.rfile.read(size)
            self.rfile.readline(4)
        self.rfile.readline(4)
        return data

    def guarded(self, action) -> None:
        try:
            action()
        except UserError as exc:
            self.reply({"error": str(exc)}, exc.status)
        except ConnectionError:
            self.close_connection = True  # the browser went away
        except OSError as exc:
            print(f"{self.path}: {exc!r}", file=sys.stderr, flush=True)
            self.reply({"error": f"The app could not save that: {exc.strerror}. Nothing was changed."}, 500)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            print(f"{self.path}: {exc!r}", file=sys.stderr, flush=True)
            self.reply({"error": f"This page and the app do not fit together. Open the page again. The app says: {exc!r}"}, 400)

    def do_GET(self) -> None:
        self.guarded(self.get)

    def do_POST(self) -> None:
        self.guarded(self.post)

    def get(self) -> None:
        path = self.path.split("?")[0]
        host = self.headers.get("Host", "").split(":")[0].lower()
        if path == "/" and host == self.modes.config.setup_host:
            path = "/setup"
        if path in FILES:
            data, kind = FILES[path]
            self.send(200, data, kind, cache="max-age=604800" if kind in (KINDS[".woff2"], KINDS[".png"]) else "no-cache")
        elif path == "/api/device":
            self.reply(self.modes.device_view(self.client_address[0]))
        elif path == "/api/state":
            self.need_login()
            self.reply(self.modes.view())
        elif path == "/api/explain":
            self.need_login()
            self.reply(self.modes.explain())
        elif path == "/api/updates":
            self.need_login()
            self.reply({"updates": self.modes.updates()})
        else:
            self.reply({"error": "no such page"}, 404)

    def need_login(self) -> None:
        if not self.modes.logged_in(self.token):
            raise UserError("Log in first", HTTPStatus.UNAUTHORIZED)

    def post(self) -> None:
        modes, ip = self.modes, self.client_address[0]
        if self.path == "/router/devices":
            if ip != str(modes.config.router):
                raise UserError("only the router may send this", HTTPStatus.FORBIDDEN)
            modes.take_hosts(self.body())
            return self.reply({"ok": True})
        # A page on another site cannot send this type without asking first.
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            raise UserError("send JSON", HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
        data = self.body()
        if not isinstance(data, dict):
            raise UserError("send a JSON object")
        if self.path == "/api/login":
            token = modes.log_in(ip, data.get("password"))
            return self.reply({"ok": True}, cookie=f"modes={token}; Path=/; HttpOnly; "
                              f"SameSite=Strict; Max-Age={SESSION_SECONDS}")
        if self.path == "/api/claim":
            modes.claim(ip, data.get("code"))
            return self.reply({"ok": True})
        self.need_login()
        actions = {
            "/api/modes": lambda: modes.set_modes(data.get("changes")),
            "/api/schedule": lambda: modes.set_schedule(data),
            "/api/schedules": lambda: modes.switch_schedules(bool(data["on"])),
            "/api/protection": lambda: modes.set_protection(bool(data["on"]), data.get("minutes")),
            "/api/devices/put": lambda: modes.put_device(data),
            "/api/devices/remove": lambda: modes.remove_device(data.get("mac")),
            "/api/pairing/start": modes.start_pairing,
            "/api/pairing/stop": lambda: setattr(modes, "pairing", None),
        }
        if self.path == "/api/updates":
            modes.ask_updater(data)
            return self.reply({"updates": modes.updates()})
        if self.path == "/api/logout":
            modes.log_out(self.token)
            return self.reply({"ok": True}, cookie="modes=; Path=/; Max-Age=0")
        if self.path not in actions:
            raise UserError("no such action", HTTPStatus.NOT_FOUND)
        actions[self.path]()
        return self.reply(modes.view())


class Server(ThreadingHTTPServer):
    """Limits what one device, and one side of the router, can hold open: without
    that a child's device could use up all connections, and stop the clock too."""
    daemon_threads = True

    def __init__(self, config: Config):
        self.children = config.children_net
        self.open: dict[socket.socket, tuple[str, float]] = {}
        self.guard = threading.Lock()
        super().__init__((config.listen, config.port), Handler)

    def verify_request(self, request: socket.socket, client_address: tuple) -> bool:
        ip = client_address[0]
        with self.guard:
            there = [other for other, _ in self.open.values()]
            side = [other for other in there if self.behind(other) == self.behind(ip)]
            if there.count(ip) >= CONNECTIONS or len(side) >= CONNECTIONS_SIDE:
                return False
            self.open[request] = (ip, time.monotonic())
        return True

    def behind(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.children

    def shutdown_request(self, request: socket.socket) -> None:
        with self.guard:
            self.open.pop(request, None)
        super().shutdown_request(request)

    def service_actions(self) -> None:
        """Twice a second and after each connection: end those that take too long."""
        with self.guard:
            for request, (_, since) in self.open.items():
                if since < time.monotonic() - CONNECTION_SECONDS:
                    with contextlib.suppress(OSError):
                        request.shutdown(socket.SHUT_RDWR)


def check(path: Path) -> int:
    try:
        catalog = profiles.Profiles.load(path)
    except profiles.ProfileError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{path}:")
    for p in catalog.by_id.values():
        opens = "everything opens" if p.only is None else ", ".join(s.name for s in p.only) or "nothing opens"
        blocks = [*p.block_sites, *p.block_services]
        print(f"  {p.name}{' (default)' if p.id == catalog.default else ''}: {opens}{', except ' + ', '.join(blocks) if blocks else ''}")
    return 0


def main() -> int:
    if sys.argv[1:] == ["check"]:
        return check(Path(os.environ.get("PROFILES") or profiles.FILE))
    if sys.argv[1:] == ["check-settings"]:  # for install.sh, before it touches the app that runs
        return check(Config.from_env().profiles_file)
    if sys.argv[1:] not in ([], ["remove"]):
        print(__doc__, file=sys.stderr)
        return 2
    config = Config.from_env()
    try:
        catalog = profiles.Profiles.load(config.profiles_file)
    except profiles.ProfileError as exc:
        raise SystemExit(str(exc)) from exc
    modes = Handler.modes = Modes(config, AdGuard(config), catalog)
    if sys.argv[1:]:
        try:
            modes.leave_adguard()
        except UserError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    threading.Thread(target=modes.run_clock, daemon=True).start()
    server = Server(config)
    print(f"listening on {config.listen}:{config.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
