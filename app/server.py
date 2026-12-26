#!/usr/bin/env python3
"""Modes: put each device on a profile in AdGuard Home.

Runs next to AdGuard Home, outside the children's router. AdGuard does the
filtering; this program gives it the rules of each profile, and one client per
device with the profile's settings and the device's current addresses. If it
stops, AdGuard keeps the last ones. A device's "mode" is the id of the profile
it is on.

    server.py          run; settings come from the environment (README.md)
    server.py check    read profiles.json and say what is in it

Needs Python 3.11 or later and nothing else.
"""

from __future__ import annotations

import base64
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
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import profiles
import update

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
CODE_TRIES = 10
SESSION_SECONDS = 180 * 86400
LIST_LATE_SECONDS = 180
MAX_BODY = 512 * 1024
UPDATE_SECONDS = 900  # what modes-update.service may take


class UserError(Exception):
    """A problem to show to the person, with an HTTP status."""

    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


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
                Path(env.get("MODES_UPDATE_STATUS") or update.STATUS),
                Path(env["RUNTIME_DIRECTORY"]) / update.REQUEST.name if "RUNTIME_DIRECTORY" in env else None)
        except ValueError as exc:
            raise SystemExit(f"bad setting: {exc}") from exc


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
    def __init__(self, config: Config):
        self.url = config.adguard_url
        login = f"{config.adguard_user}:{config.adguard_password}".encode()
        self.auth = "Basic " + base64.b64encode(login).decode()

    def call(self, path: str, body: dict | None = None):
        request = urllib.request.Request(
            f"{self.url}/control/{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                data = reply.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode(errors="replace").strip()
            if exc.code in (401, 403):
                detail = "AdGuard refused this app's login"
            raise UserError(f"AdGuard: {detail}", HTTPStatus.BAD_GATEWAY) from exc
        except OSError as exc:
            raise UserError("AdGuard is not answering", HTTPStatus.BAD_GATEWAY) from exc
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
        self.failed_logins: dict[str, list[float]] = {}
        self.state = {"devices": [], "others": new_entry(OTHERS, OTHERS_NAME, self.default), "schedules_on": True,
                      "schedule": [], "managed": [], "tags": {}, "rules": [], "sessions": {},
                      "hosts": {}, "hosts_at": 0}
        if config.state_file.exists():
            self.state.update(json.loads(config.state_file.read_text()))
            self.leave_missing_profiles()

    def leave_missing_profiles(self) -> None:
        """Put the default where a profile is named that profiles.json no longer has."""
        def known(mode: str | None) -> str | None:
            return mode if mode is None or mode in self.profiles else self.default

        for entry in self.entries():
            if entry["mode"] not in self.profiles:
                print(f"{entry['name']}: there is no profile {entry['mode']!r} any more, now on "
                      f"{self.default!r}", file=sys.stderr, flush=True)
            entry.update({k: known(entry[k]) for k in ("mode", "then", "resume")})
        for owner in (*self.entries(), self.state):
            owner["schedule"] = tidy([{**c, "mode": known(c["mode"])} for c in owner["schedule"]])

    # Storage

    def save(self) -> None:
        path = self.config.state_file
        temporary = path.with_suffix(".new")
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.state, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        temporary.replace(path)

    @contextlib.contextmanager
    def change(self):
        """Change the state and AdGuard together, or neither."""
        with self.lock:
            before = copy.deepcopy(self.state)
            try:
                yield
                self.sync()
            except Exception:
                self.state = before
                with contextlib.suppress(UserError):
                    self.sync()
                raise
            self.save()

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
        raise UserError("That device is no longer in the list", HTTPStatus.NOT_FOUND)

    def addresses(self) -> dict[str, list[str]]:
        """MAC -> IPv4 addresses in the children's network. An address that two
        devices claim belongs to neither, so it gets the strict default."""
        claimed: dict[str, list[str]] = {}
        for mac, host in self.state["hosts"].items():
            for ip in host["ips"]:
                claimed.setdefault(ip, []).append(mac)
        result: dict[str, list[str]] = {}
        for ip, macs in claimed.items():
            if len(macs) == 1:
                result.setdefault(macs[0], []).append(ip)
        return result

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
        clients = {OTHERS_NAME: self.client(OTHERS_NAME, self.state["others"]["mode"], [
            str(self.config.children_net), str(self.config.router)], house)}
        for d in self.state["devices"]:
            clients[d["name"]] = self.client(d["name"], d["mode"], [d["mac"], *now.get(d["mac"], [])], house)
        return clients

    def own_address(self) -> str:
        """The address this app answers on, as the children's router reaches it."""
        if not ipaddress.ip_address(self.config.listen).is_unspecified:
            return self.config.listen
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((str(self.config.router), 9))  # sends nothing; picks the way there
            return s.getsockname()[0]

    def give_tags(self, supported: list[str]) -> None:
        """A tag for each profile with rules. A profile keeps the one it has."""
        need = [p.id for p in self.profiles.values() if p.has_rules]
        tags = {k: v for k, v in self.state["tags"].items() if k in need and v in supported}
        free = [t for t in (*FIRST_TAGS, *sorted(supported)) if t not in tags.values()]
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
        have = self.adguard.call("filtering/status")["user_rules"] or []
        start = have.index(RULES_START) if RULES_START in have else len(have)
        end = have.index(RULES_END, start) + 1 if RULES_END in have[start:] else start
        # A line of ours outside the block is left from an edit in AdGuard's page.
        strays = {*self.state["rules"], RULES_START, RULES_END}
        before, after = ([r for r in part if r not in strays] for part in (have[:start], have[end:]))
        want = [*before, RULES_START, *ours, RULES_END, *after]
        if want != have:
            self.adguard.call("filtering/set_rules", {"rules": want})
        self.state["rules"] = ours

    def sync(self) -> None:
        """Make AdGuard's rules and clients match. Leaves what it did not create alone."""
        with self.lock:
            answer = self.adguard.call("clients")
            self.give_tags(answer["supported_tags"])
            self.write_rules()
            wanted = self.wanted()
            existing = {c["name"]: c for c in answer["clients"] or []}
            managed = set(self.state["managed"])
            for name in wanted.keys() & existing.keys() - managed:
                if name != OTHERS_NAME:
                    raise UserError(f"AdGuard already has a client called {name}. "
                                    "Use another name, or remove it in AdGuard.")
            for name in managed & existing.keys() - wanted.keys():
                self.adguard.call("clients/delete", {"name": name})

            def same(name: str) -> bool:
                have, want = existing[name], wanted[name]
                return (sorted(i.lower() for i in have["ids"]) == want["ids"]
                        and (have["tags"] or []) == want["tags"]
                        and (want["use_global_blocked_services"] or not have["blocked_services"])
                        and all(have[k] == v for k, v in want.items() if type(v) is bool)
                        and all(have["safe_search"].get(k) == v for k, v in want.get("safe_search", {}).items()))

            changed = [n for n in wanted if n in existing and not same(n)]
            # An address may move from one device to another, and AdGuard refuses
            # two clients with the same one: first drop, then set.
            for name in changed:
                keep = [i for i in existing[name]["ids"] if i.lower() in wanted[name]["ids"]]
                if keep and len(keep) < len(existing[name]["ids"]):
                    self.adguard.call("clients/update",
                                      {"name": name, "data": {**wanted[name], "ids": keep}})
            for name in changed:
                self.adguard.call("clients/update", {"name": name, "data": wanted[name]})
            for name in wanted.keys() - existing.keys():
                self.adguard.call("clients/add", wanted[name])
            self.state["managed"] = sorted(wanted)

    def explain(self) -> dict:
        """What each profile does now: its own settings, and AdGuard's where it
        follows them."""
        call = self.adguard.call
        lists, services, house = call("filtering/status"), call("blocked_services/get"), self.adguard.house()
        upstream = call("dns_info")["upstream_dns"]
        known = next(((name, blocks) for name, (blocks, servers) in UPSTREAMS.items()
                      if upstream and set(upstream) <= servers), None)
        ours = {*self.state["rules"], RULES_START, RULES_END}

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
            "own_rules": len([r for r in lists["user_rules"] or [] if r and r not in ours
                              and not r.startswith(("!", "#"))]),
            "services": named(services["ids"] or []), "services_pause": len(services["schedule"]) > 1,
            "upstream": {"name": known[0] if known else ", ".join(upstream), "blocks": known and known[1]}}

    def adguard_problems(self) -> dict[str, str]:
        """Reasons why AdGuard would not do what the profiles say."""
        problems = {}
        if not self.adguard.call("status")["protection_enabled"]:
            problems["protection"] = "AdGuard's protection is switched off, so it blocks nothing"
        elif not self.adguard.call("filtering/status")["enabled"]:
            problems["filtering"] = "AdGuard's filtering is switched off, so no list and no profile's own rule works"
        if unknown := {s for p in self.profiles.values() for s in p.block_services} - (self.services or {}).keys():
            problems["services"] = f"AdGuard knows no service called {', '.join(sorted(unknown))}, so no profile blocks it"
        return problems

    # The clock

    def schedule_of(self, device: dict) -> list[dict]:
        """What the device follows now: its own periods, then the shared ones."""
        if not self.state["schedules_on"] or not device["follows"]:
            return []
        return merge(device["schedule"], [] if device["mac"] == OTHERS else self.state["schedule"])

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
            due = [d for d in self.entries() if d["until"] and d["until"] <= now]
            for device in due:
                device.update(mode=device["then"], until=None, then=None)
            for device in self.entries():
                if schedule := self.schedule_of(device):
                    at, change = around(schedule, now)[0]
                    if at > device["since"]:
                        mode, resume = step(device["then"] or device["mode"], device["resume"], change)
                        device.update(mode=mode, resume=resume, until=None, then=None, since=int(now))
                        due.append(device)
            if not due and not full:
                return
            if due:
                self.save()
            problems = {}
            try:
                self.sync()
                self.save()
                problems |= self.adguard_problems()
            except UserError as exc:
                problems["adguard"] = f"{exc}. AdGuard keeps the last profiles."
            age = now - self.state["hosts_at"]
            if not self.state["hosts_at"]:
                problems["router"] = "The router has not sent its device list yet"
            elif age > LIST_LATE_SECONDS:
                problems["router"] = (f"The router last sent its device list {int(age // 60)} minutes "
                                      "ago. A device that changes address counts as not set up.")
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
        hosts = {}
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
            hosts[mac.lower()] = {"ips": sorted(ips), "name": name}
        with self.lock:
            moved = hosts != self.state["hosts"]
            self.state["hosts"], self.state["hosts_at"] = hosts, int(time.time())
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
                    raise UserError("unknown mode")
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
        """After a schedule is edited or switched, only its later changes count."""
        for device in devices:
            device["since"] = int(time.time())
            if not self.schedule_of(device):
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
                    raise UserError("unknown mode")
                self.state["devices"].append(new_entry(mac, name, mode))
            else:
                raise UserError("The router does not know that device", HTTPStatus.NOT_FOUND)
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
                            "ends": int(time.time()) + CODE_SECONDS, "tries": 0}

    def current_pairing(self) -> dict | None:
        if self.pairing and self.pairing["ends"] < time.time():
            self.pairing = None
        if self.pairing and self.pairing["ip"] and not self.pairing["mac"]:
            self.pairing["mac"] = self.mac_of(self.pairing["ip"])  # the list may come later
        return self.pairing

    def claim(self, ip: str, code: object) -> None:
        with self.lock:
            if ipaddress.ip_address(ip) not in self.config.children_net:
                raise UserError("Open this page on the device you are setting up, "
                                "connected to the children's network")
            pairing = self.current_pairing()
            if not pairing or pairing["ip"]:
                raise UserError("No code is waiting. Ask for a new one.")
            pairing["tries"] += 1
            if not hmac.compare_digest(pairing["code"], re.sub(r"\D", "", str(code))):
                if pairing["tries"] >= CODE_TRIES:
                    self.pairing = None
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
            sessions[hashlib.sha256(token.encode()).hexdigest()] = int(now + SESSION_SECONDS)
            self.save()
        return token

    def logged_in(self, token: str) -> bool:
        key = hashlib.sha256(token.encode()).hexdigest()
        return self.state["sessions"].get(key, 0) > time.time()

    def log_out(self, token: str) -> None:
        with self.lock:
            self.state["sessions"].pop(hashlib.sha256(token.encode()).hexdigest(), None)
            self.save()

    # Updates, which another program makes: see update.py

    def updates(self) -> dict | None:
        """The installed version and the others, or None if install.sh was not used."""
        request, status = self.config.update_request, self.config.update_status
        if not request or not status.exists():
            return None
        found = json.loads(status.read_text())
        doing = found["doing"]
        return {**found, "busy": request.exists() or bool(doing and doing["since"] > time.time() - UPDATE_SECONDS)}

    def ask_updater(self, data: dict) -> None:
        now = self.updates()
        if not now:
            raise UserError("This app was not installed with install.sh, so it cannot update itself")
        if now["busy"]:
            raise UserError("The updater is still busy", HTTPStatus.CONFLICT)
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
                    "setup_host": self.config.setup_host,
                    "installed": updates and {**updates["installed"], "newer": len(updates["newer"])}}

    def device_view(self, ip: str) -> dict:
        """What a device may see about itself: its name, profile and timer."""
        with self.lock:
            mac = self.mac_of(ip)
            device = self.device(mac) if mac else None
            if not device:
                return {"known": False}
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
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            print(f"{self.path}: {exc!r}", file=sys.stderr, flush=True)
            self.reply({"error": "That request does not make sense"}, 400)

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


def check(path: Path) -> int:
    try:
        catalog = profiles.Profiles.load(path)
    except profiles.ProfileError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{path}:")
    for p in catalog.by_id.values():
        opens = "everything opens" if p.only is None else ", ".join(s.name for s in p.only) or "nothing opens"
        print(f"  {p.name}{' (default)' if p.id == catalog.default else ''}: {opens}")
    return 0


def main() -> int:
    if sys.argv[1:] == ["check"]:
        return check(Path(os.environ.get("PROFILES") or profiles.FILE))
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    config = Config.from_env()
    try:
        catalog = profiles.Profiles.load(config.profiles_file)
    except profiles.ProfileError as exc:
        raise SystemExit(str(exc)) from exc
    Handler.modes = Modes(config, AdGuard(config), catalog)
    threading.Thread(target=Handler.modes.run_clock, daemon=True).start()
    server = ThreadingHTTPServer((config.listen, config.port), Handler)
    server.daemon_threads = True
    print(f"listening on {config.listen}:{config.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
