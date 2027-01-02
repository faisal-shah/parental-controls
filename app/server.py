#!/usr/bin/env python3
"""Parental Controls: put each device on a profile in AdGuard Home.

Runs on the OpenWrt router, next to AdGuard Home. AdGuard does the filtering;
this program gives it the rules of each profile, and one client per device with
the profile's settings and the device's current addresses. If it stops, AdGuard
keeps the last ones. A device's "mode" is the id of the profile it is on. Apart from
that, the router's firewall lets a device use the internet or not: see internet.py.

    server.py                   run; adguard-profiles.init gives it its settings
    server.py check             look at the settings and at profiles.json
    server.py remove            take this app's clients and rules out of AdGuard

Needs nothing but Python 3.13 and its standard library.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer

import activity
import history
import internet
import library
import links
import outside
import passwords
import profiles
import router
import signs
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
# In the AdGuard of every router that has the app: with other lines it would not find its rules again.
RULES_START = "! AdGuard Profiles: start. It rewrites these lines."
RULES_END = "! AdGuard Profiles: end."
UPSTREAMS = {  # DNS services that block things themselves, in every mode
    "Cloudflare for Families": ("malware and adult sites", {
        "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"}),
    "Cloudflare, malware filter": ("malware", {
        "1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"}),
}
CODE_SECONDS = 600
CODE_TRIES = 10  # for each address
SESSION_SECONDS = 180 * 86400
MAX_BODY = 512 * 1024  # a file with all of a person's profiles and services
MAX_STRANGER = 1024  # from one who is not logged in: 20 of the other kind at once would fill the router's memory
THREAD_STACK = 1 << 20  # the C library of OpenWrt gives 128 KB, which nested JSON overflows
CLOCK_JUMP = 120  # seconds; more than that is no small correction
SETTLED = 3600  # after so many seconds a router that gets the time has it
ROOM = 10 * 1024 * 1024  # of storage that AdGuard's log must leave
UPDATE_SECONDS = 900  # after this, an update that has not ended is taken for stopped
REQUEST_SECONDS = 30  # and a request that nobody took, for lost
CONNECTIONS = 20  # at once, for each address
CONNECTIONS_SIDE = 150  # and for the children's network, and for all others
CONNECTION_SECONDS = 60
COUNT_SECONDS = 10  # between two looks at the traffic
BY = contextvars.ContextVar("by", default="The app itself")  # where a change comes from, for the history
# What a browser calls itself, and what that is: it tells apart phones that are not on the router's own network.
MACHINES = {"iPhone": "iPhone", "iPad": "iPad", "Android": "Android", "Windows": "Windows", "Macintosh": "Mac or iPad", "CrOS": "Chromebook", "Linux": "Linux"}


class UserError(Exception):
    """A problem to show to the person, with an HTTP status."""

    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


PIN = re.compile("[0-9]{6}")  # for this app only, and easy to type. In the code and its files it is the password
GUESSES, ALL_GUESSES = 8, 40  # wrong PINs from one address in five minutes, and from all together in an hour: a PIN is short, and addresses are easy to change
PASSWORD_SECONDS = 60  # that another password may take: AdGuard starts again for it
ANSWER_SECONDS = 20  # to say whether something will be done
DOING_SECONDS = 150  # after this, what router.py does has ended, however it did
LISTENED_SECONDS = 7 * 86400  # so long a person who has seen all channels is not told again that the air is full
LOOK_SECONDS = 6 * 3600  # after this, router.py looks again which networks there are in the house


class GivesWay(Exception):
    """The clock's own talk with AdGuard stops here, for someone who switches the internet."""


class Refused(UserError):
    """AdGuard is there, but does not accept this one thing."""


@dataclass(frozen=True)
class Config:
    adguard_url: str
    adguard_user: str
    adguard_password: str
    lan: ipaddress.IPv4Interface  # this router in the children's network
    password: str
    state_file: Path
    port: int
    profiles_file: Path
    update_status: Path
    update_request: Path
    leases: Path
    neighbours: Path
    nft: str = "/usr/sbin/nft"
    lan_device: str = "br-lan"
    devices_folder: Path = Path("/sys/class/net")
    router_status: Path = router.STATUS
    router_request: Path = router.REQUEST
    address: str = router.ADDRESS  # of this app in the children's network, whatever that network is
    offloading: bool = False  # the router's flow offloading, which passes by all firewall rules
    wan_device: str = ""  # its port for the internet; empty while that comes by Wi-Fi and is not there
    look_outside: bool = True  # whether the internet is there

    @classmethod
    def from_env(cls) -> Config:
        env = os.environ
        needed = ("ADGUARD_URL", "ADGUARD_USER", "ADGUARD_PASSWORD", "LAN", "APP_PASSWORD")
        missing = [name for name in needed if not env.get(name)]
        if missing:
            raise SystemExit(f"these settings are missing: {', '.join(missing)}. Look at /etc/config/adguard-profiles")
        try:
            return cls(
                env["ADGUARD_URL"].rstrip("/"), env["ADGUARD_USER"], env["ADGUARD_PASSWORD"],
                ipaddress.IPv4Interface(env["LAN"]), env["APP_PASSWORD"],
                Path(env.get("APP_STATE", updater.STATE)), int(env.get("APP_PORT", "8080")),
                Path(env.get("PROFILES", profiles.FILE)),
                Path(env.get("APP_STATUS", updater.STATUS)), Path(env.get("APP_REQUEST", updater.REQUEST)),
                Path(env.get("LEASES", "/tmp/dhcp.leases")), Path(env.get("NEIGHBOURS", "/proc/net/arp")),
                env.get("NFT", cls.nft), env.get("LAN_DEVICE", cls.lan_device), Path(env.get("NETWORK_DEVICES", cls.devices_folder)),
                Path(env.get("ROUTER_STATUS", router.STATUS)), Path(env.get("ROUTER_REQUEST", router.REQUEST)),
                env.get("ADDRESS", router.ADDRESS), env.get("OFFLOADING") == "1", env.get("WAN_DEVICE", ""), env.get("LOOK_OUTSIDE") != "0")
        except ValueError as exc:
            raise SystemExit(f"bad setting: {exc}") from exc


PROTECTION_OFF = "AdGuard protection is switched off, so AdGuard blocks nothing on any device, whatever its profile. The switch is under All your devices."


# What the app sets for a device, each with a timer and schedules of its own, and where
# the state has the schedule that all devices share.
TRACKS = {"profile": "schedule", "internet": "internet_schedule"}
INTERNET = ("on", "off")  # the modes of the second


def new_plan(mode: str) -> dict:
    """`until` and `then` are a timer. `since` is when the mode or schedule was last set: a
    scheduled change before that has nothing left to do. `resume` is the mode to go back
    to when a scheduled period ends."""
    return {"mode": mode, "until": None, "then": None, "schedule": [], "follows": True, "since": int(time.time()), "resume": None}


def new_entry(mac: str, name: str, mode: str) -> dict:
    """A device, with the addresses it was last seen at. It is also the plan of its profile."""
    return {"mac": mac, "name": name, "ips": [], **new_plan(mode), "internet": new_plan("on")}


def plan_of(device: dict, track: str) -> dict:
    return device if track == "profile" else device["internet"]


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
    day, times, last = time.localtime(now), [], 0
    for offset in (-1, 0, 1):
        for c in schedule:  # in its own order, also in the night in which the clock skips an hour
            last = max(last, int(time.mktime((day.tm_year, day.tm_mon, day.tm_mday + offset, 0, c["at"], 0, 0, 0, -1))))
            times.append((last, c["mode"]))
    return [t for t in times if t[0] <= now][-1], [t for t in times if t[0] > now]


def around_ours(rules: list[str]) -> tuple[list[str], list[str], list[str]]:
    """AdGuard's custom rules before those of this app, its own, and those after them."""
    start = rules.index(RULES_START) if RULES_START in rules else len(rules)
    end = rules.index(RULES_END, start) + 1 if RULES_END in rules[start:] else start
    return rules[:start], rules[start:end], rules[end:]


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
        self.gives_way: Callable[[], bool] = lambda: False  # to someone who waits: see Modes.promptly()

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
            raise UserError("AdGuard refused this app's login. If the name and password in /etc/config/adguard-profiles are right, "
                            "wait 15 minutes: AdGuard locks out after five wrong tries", HTTPStatus.BAD_GATEWAY) from exc

    def call(self, path: str, body: dict | None = None):
        if body is None and self.gives_way():
            raise GivesWay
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
        except (OSError, http.client.HTTPException) as exc:  # the second: it ended while it answered
            reason = getattr(exc, "reason", exc)
            what = ("takes too long to answer" if isinstance(reason, TimeoutError)
                    else "is not running" if isinstance(reason, ConnectionRefusedError)
                    else f"cannot be reached: {getattr(reason, 'strerror', None) or reason}")
            raise UserError(f"AdGuard at {self.url} {what}", HTTPStatus.BAD_GATEWAY) from exc
        if data[:1] in (b"{", b"["):
            return json.loads(data)
        if body is None and data.strip() != b"null":
            raise UserError(f"What answers at {self.url} is not AdGuard, or its setup is not finished: open it in a browser", HTTPStatus.BAD_GATEWAY)
        return None

    def house(self) -> dict:
        """The global settings that a profile can follow or not."""
        return {"adult": self.call("parental/status")["enabled"],
                "malware": self.call("safebrowsing/status")["enabled"],
                "safe_search": self.call("safesearch/status")}


def private(path: Path, how: int) -> int:
    """Open a file next to the state to write to it: `how` is os.O_TRUNC or os.O_APPEND. Never
    through a link, which root would follow to any file."""
    f = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | how, 0o600)
    if os.geteuid() == 0:  # `service adguard-profiles pin`; the app must still be able to use it
        owner = path.parent.stat()
        os.fchown(f, owner.st_uid, owner.st_gid)
    return f


def read_state(path: Path) -> tuple[dict | None, list[str]]:
    """What was saved last, and what to say about it. If the power went between the two steps of
    Modes.write(), that is the new one; if the file is damaged, the one before it serves."""
    damaged = []
    for file in (path, path.with_suffix(".new"), path.with_suffix(".old")):
        try:
            saved = json.loads(file.read_text())
            _ = saved["devices"], saved["others"]
            return saved, [f"{damaged[0]} The one before it is used. Look at the devices and schedules: the last change may be missing."] if damaged else []
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, TypeError) as exc:
            damaged.append(f"The app's file with the devices is damaged ({exc}).")
    return None, [f"{damaged[0]} There is no other, so every device has to be set up again."] if damaged else []


def clean_name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not 1 <= len(name) <= 40:
        raise UserError("Give a name of 1 to 40 letters")
    return name


def send_event(name: str) -> str:
    """Start the helper that waits for this. Returns why not, if it is so."""
    try:
        subprocess.run(["ubus", "call", "service", "event", json.dumps({"type": name, "data": {}})], capture_output=True, text=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return (getattr(exc, "stderr", "") or str(exc)).strip()
    return ""


class Modes:
    """The devices and their modes, and what AdGuard is told."""

    def __init__(self, config: Config, adguard: AdGuard, catalog: profiles.Profiles):
        self.config, self.adguard = config, adguard
        self.built_in, self.default = catalog, catalog.default
        self.services: dict[str, dict] | None = None  # AdGuard's, by id; asked for once of each version
        self.adguard_version = ""
        self.lock = threading.RLock()  # also held while a change is brought to AdGuard
        self.waiting: set[object] = set()  # for the lock, to switch the internet
        self.repairs: int | None = None  # the thread in which the clock only looks at AdGuard
        adguard.gives_way = lambda: bool(self.waiting) and self.repairs == threading.get_ident() and not self.again
        self.again = False  # the clock gave way before it was done, and must not do so twice in a row
        self.clocks = time.time(), time.monotonic()  # at the last tick
        self.began, self.settled = self.clocks[0], self.clocks[1] + SETTLED  # when this started, by the clock as it is now; and when that must be right
        self.emptied = -float("inf")  # when AdGuard's log was, by the second clock
        self.moves: list[float] = []  # when a device had another address, in the last minute
        self.next_online = 0.0  # when the internet of a device changes by itself
        self.pairing: dict | None = None
        self.problems: dict[str, str] = {}
        self.outside, self.looked, self.look_now = "", 0.0, threading.Event()  # why there is no internet, when that was looked at, and to do it at once
        self.signs = signs.Signs(config.devices_folder, config.wan_device)
        self.protection: dict | None = None  # AdGuard's main switch, as last seen; None while it does not answer
        self.conflicts: dict[str, str] = {}  # what other clients in AdGuard stand in the way of
        self.strays: dict[str, str] = {}  # other clients in AdGuard that decide for a device behind the router
        self.hosts: dict[str, dict] = {}  # what is on the network now: MAC -> its addresses and name
        self.links: dict[str, str] = {}  # MAC -> the port that it was last heard on, or Wi-Fi
        self.plugged: list[dict] = []  # the devices for which that has just changed
        self.failed_logins: dict[str, list[float]] = {}
        self.state = {"devices": [], "others": new_entry(OTHERS, OTHERS_NAME, self.default), "schedules_on": True,
                      "schedule": [], "internet_schedule": [], "managed": [], "tags": {}, "sessions": {}, "left": None,  # the storage that was free once AdGuard's log was emptied
                      "password": None, "changed": {"adguard": None, "router": None}, "network": None, "note": None, "own": copy.deepcopy(library.EMPTY),
                      "kept": {kind: [] for kind in library.KINDS},  # see library.keep()
                      "seen": {}}  # what AdGuard was set to, and the version of this app: see look_at_adguard()
        self.stored = copy.deepcopy(self.state)  # what the file holds
        self.history = history.History(config.state_file.with_name("history.jsonl"), private)
        self.traffic = activity.Traffic(config.update_request.with_name("traffic.json"))
        self.firewall = internet.Firewall(config.nft, config.lan_device, self.used)
        self.asked: internet.Access | None = None  # of the firewall, the last time
        saved, notes = read_state(config.state_file)
        if saved:
            self.state |= {k: v for k, v in saved.items() if k in self.state}
            self.links = {d["mac"]: d["link"] for d in self.state["devices"] if d.get("link")}  # one that is asleep says nothing for hours
            self.stored = copy.deepcopy(self.state)
            notes += self.adopt_services()
            self.build()
            notes += self.leave_missing_profiles()
        else:
            self.build()
        if notes:
            self.state["note"] = {"text": " ".join(notes), "until": int(time.time()) + 86400}
            print(*notes, file=sys.stderr, flush=True)
        was, self.state["network"] = self.state["network"], str(config.lan.network)
        if was not in (None, self.state["network"]):  # router.py changed it, which goes into the history
            with contextlib.suppress(OSError):  # a full disk must not keep the app from starting
                self.save()

    def build(self) -> None:
        """All profiles and services: those that come with the app, and a person's own."""
        self.all = self.built_in.with_own(self.state["own"])
        self.profiles = self.all.by_id
        self.state["kept"] = library.keep(self.state["own"], self.built_in)

    def adopt_services(self) -> list[str]:
        """Keep what a person's profiles use of the services that this version lacks."""
        names = library.adopt(self.state["own"], self.state["kept"], self.built_in)
        said = f"{' and '.join(names)}: no longer built in, and now among your own services, with the domains from the version before."
        return [said] if names else []

    def leave_missing_profiles(self) -> list[str]:
        """Put the default where a profile is named that profiles.json no longer has."""
        def known(mode: str | None) -> str | None:
            return mode if mode is None or mode in self.profiles else self.default

        lost = {m for e in self.entries() for m in (e["mode"], e["then"], e["resume"])}
        lost |= {c["mode"] for owner in (*self.entries(), self.state) for c in owner["schedule"]}
        lost -= {None, *self.profiles}
        for entry in self.entries():
            entry.update({k: known(entry[k]) for k in ("mode", "then", "resume")})
        for owner in (*self.entries(), self.state):
            owner["schedule"] = tidy([{**c, "mode": known(c["mode"])} for c in owner["schedule"]])
        said = (f"This version has no profile {' or '.join(sorted(lost))}. Devices and schedules that used it are now on "
                f"{self.profiles[self.default].name}. Going to another version does not bring that back: check them.")
        return [said] if lost else []

    # Storage

    def save(self, causes: dict[str, str] | None = None) -> None:
        """`causes` has where some changes come from, by the keys of history.compare()."""
        if self.state == self.stored:
            return  # flash memory wears out
        self.write(self.state)
        before, self.stored = self.stored, copy.deepcopy(self.state)
        self.history.add([(about, what, (causes or {}).get(key, BY.get()))
                          for about, what, key in history.compare(before, self.stored, self.names)])

    def names(self, state: dict, kind: str) -> dict[str, str]:
        """What the profiles or services in a state are called."""
        if kind == "adguard":
            return {i: s["name"] for i, s in (self.services or {}).items()}
        built_in = self.built_in.by_id if kind == "profiles" else getattr(self.built_in, kind)
        return {i: s.name for i, s in built_in.items()} | {s["id"]: s["name"] for s in state["own"][kind]}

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
        with open(private(temporary, os.O_TRUNC), "w") as f:
            json.dump(state, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(OSError):  # the one before, for read_state()
            path.replace(path.with_suffix(".old"))
        temporary.replace(path)

    @contextlib.contextmanager
    def promptly(self):
        """Hold the lock, for the internet. The clock, which asks AdGuard a dozen things twice a
        minute, stops at the next one if it has changed nothing yet, and does that again later."""
        me = object()
        self.waiting.add(me)
        try:
            self.lock.acquire()
        finally:
            self.waiting.discard(me)
        try:
            yield
        finally:
            self.lock.release()

    def ask_first(self) -> None:
        """An AdGuard that hangs must do so here, where nobody waits for the lock."""
        self.adguard.call("status")

    @contextlib.contextmanager
    def change(self, adguard: bool = True):
        """Change the state, the firewall and AdGuard together, or none. AdGuard has no part
        in the internet, so it may be away then, and the storage full: nobody may stay cut off
        for that. A conflict in AdGuard that was there before does not stand in the way of
        other changes."""
        if adguard:
            try:
                self.ask_first()
            except UserError as exc:
                raise UserError(f"{exc}. Nothing was changed.", exc.status) from exc
        with self.lock if adguard else self.promptly():
            before, known, access = copy.deepcopy(self.state), self.in_conflict(), self.access()
            try:
                yield
                if self.access() != access:  # else trouble with the firewall is no reason to refuse
                    self.asked = self.access()
                    self.firewall.put(self.asked)
                if adguard:
                    self.sync()
                    if new := self.in_conflict().keys() - known.keys():
                        raise UserError(self.in_conflict()[min(new)])
                    self.save()
                else:
                    self.save_or_say({}, self.problems)
                self.look_ahead()
            except Exception as exc:
                # What was already added to AdGuard is ours to take out again.
                before["managed"] = sorted({*before["managed"], *self.state["managed"]})
                self.state = before
                self.build()
                if self.asked != access:
                    self.apply_internet()
                if adguard:
                    with contextlib.suppress(UserError, OSError):
                        self.sync()
                        self.save()
                if isinstance(exc, internet.FirewallError):
                    raise UserError(f"The router's firewall did not do this. It says: {exc}. Nothing was changed.", HTTPStatus.INTERNAL_SERVER_ERROR) from exc
                if isinstance(exc, UserError) and exc.status == HTTPStatus.BAD_GATEWAY:
                    raise UserError(f"{exc}. Nothing was changed.", exc.status) from exc
                raise

    def access(self) -> internet.Access:
        def macs(devices: list[dict]) -> frozenset[str]:
            return frozenset(d["mac"] for d in devices)

        devices = self.state["devices"]
        return internet.Access(macs([d for d in devices if d["internet"]["mode"] == "off"]),
                               macs(devices) if self.state["others"]["internet"]["mode"] == "off" else None)

    def apply_internet(self, again: bool = False) -> None:
        """Give the firewall what the state says, if that is new. What fails is a problem to
        show, and is tried `again` twice a minute."""
        access = self.access()
        if access == self.asked and not again:
            return
        self.asked = access
        try:
            self.firewall.put(access)
            self.problems.pop("internet", None)
        except internet.FirewallError as exc:
            self.problems["internet"] = (f"The router's firewall does not do what this app asks, so it may not be true here which device can use the "
                                         f"internet, and no traffic is counted. It says: {exc}. If it stays, install the app again: that keeps the devices.")
            print(self.problems["internet"], file=sys.stderr, flush=True)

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
        """Address -> the MAC addresses that have it."""
        places = {mac: host["ips"] for mac, host in self.hosts.items()} | {d["mac"]: d["ips"] for d in self.state["devices"]}
        claimed: dict[str, list[str]] = {}
        for mac, ips in places.items():
            for ip in ips:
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
                "use_global_settings": p.follows, "filtering_enabled": p.filtering,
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
        clients = {OTHERS_NAME: self.client(OTHERS_NAME, self.state["others"]["mode"], [str(self.config.lan.network)], house)}
        for d in self.state["devices"]:
            clients[d["name"]] = self.client(d["name"], d["mode"], [d["mac"], *now.get(d["mac"], [])], house)
        return clients

    def give_tags(self, supported: list[str]) -> None:
        """A tag for each profile with rules. A profile keeps the one it has."""
        need = [p.id for p in self.profiles.values() if p.has_rules]
        tags = {k: v for k, v in self.state["tags"].items() if k in need and v in supported}
        free = [t for t in (*FIRST_TAGS, *sorted(supported)) if t in supported and t not in tags.values()]
        for profile in need:
            if profile not in tags:
                if not free:
                    raise UserError(f"AdGuard can tell apart only {len(supported)} profiles that allow or block services of their own. "
                                    "Delete one that you do not need.")
                tags[profile] = free[0]
                free = [t for t in free if t != free[0]]
        self.state["tags"] = tags

    def known_services(self, again: bool = False) -> dict[str, dict]:
        if self.services is None or again:
            self.services = {s["id"]: s for s in self.adguard.call("blocked_services/all")["blocked_services"]}
        return self.services

    def write_rules(self) -> None:
        """Keep the profiles' rules in AdGuard's custom rules, between two comment
        lines, and leave every other rule there alone."""
        services = ({k: s["rules"] for k, s in self.known_services().items()}
                    if any(p.block_services for p in self.profiles.values()) else {})
        ours = [rule for p in self.profiles.values() if p.has_rules
                for rule in p.rules(self.state["tags"][p.id], services)]
        self.put_rules([RULES_START, *ours, RULES_END])

    def put_rules(self, block: list[str]) -> None:
        have = self.adguard.call("filtering/status")["user_rules"] or []
        before, inside, after = around_ours(have)
        ours = {*block, *inside, RULES_START, RULES_END}  # outside, such a line is left from an edit in AdGuard's page
        want = [*(r for r in before if r not in ours), *block, *(r for r in after if r not in ours)]
        if want != have:
            self.adguard.call("filtering/set_rules", {"rules": want})

    def leave_adguard(self) -> None:
        """Take out everything this app put into AdGuard."""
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
        """Clients that this app did not make, for a device on this network that
        nobody set up here. One for a wider network decides nothing here, because
        AdGuard takes the narrowest that fits."""
        found, ours = {}, [i for d in self.state["devices"] for i in (d["mac"], *self.addresses().get(d["mac"], []))]
        for name, client in foreign.items():
            for i in map(str.lower, client["ids"]):
                try:
                    net = ipaddress.ip_network(i, strict=False)
                except ValueError:
                    continue
                if net.version == 4 and net.subnet_of(self.config.lan.network) and net != self.config.lan.network and i not in ours:
                    found[f"client {name}"] = (f"In AdGuard, the client {name} decides what {i} may open, not this app. "
                                               "To change that, first set up here what it is for, each device on the profile it should have. "
                                               "Then remove the client in AdGuard: Settings > Client settings.")
        return found

    def explain(self) -> dict:
        """What each profile does now: its own settings, and AdGuard's where it
        follows them."""
        call = self.adguard.call
        lists, services, house = call("filtering/status"), call("blocked_services/get"), self.adguard.house()
        upstream = [u for u in call("dns_info")["upstream_dns"] if not u.startswith("[/")]  # those are for some names only
        known = next(((name, blocks) for name, (blocks, servers) in UPSTREAMS.items()
                      if upstream and set(upstream) <= servers), None)
        own_rules = self.own_rules(lists)
        # AdGuard answers these before it looks at a profile's rules. "A", "AAAA" and the name itself stand for the real answer, which it does check.
        rewrites = [w for w in call("rewrite/list") or [] if w["enabled"] and w["answer"] not in ("A", "AAAA", "0.0.0.0", "::", w["domain"], self.config.address)] \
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
                    "blocks": [{"name": s.name, "domains": s.domains} for s in p.blocks], "block_services": named(p.block_services),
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

    def own_rules(self, filtering: dict) -> list[str]:
        """AdGuard's custom rules that are not from this app."""
        before, _, after = around_ours(filtering["user_rules"] or [])
        return [r for r in before + after if r and not r.startswith(("!", "#"))]

    def adguard_problems(self) -> dict[str, str]:
        """Reasons why AdGuard would not do what the profiles say."""
        problems, filtering = {}, self.adguard.call("filtering/status")
        self.look_at_adguard(filtering)
        if not self.protection["on"]:
            problems["protection"] = PROTECTION_OFF
        elif not filtering["enabled"]:
            problems["filtering"] = ("AdGuard's filtering is switched off, so no list and no profile's own rule works. "
                                     "In AdGuard, open Settings > General settings and switch on the blocking with filters.")
        used = {s for p in self.profiles.values() for s in p.block_services}
        if used and (unknown := used - self.known_services().keys()):
            problems["services"] = f"AdGuard knows no service called {', '.join(sorted(unknown))}, so no profile blocks it"
        return problems

    def look_at_adguard(self, filtering: dict) -> None:
        """Remember what AdGuard is set to, so that the history can say what is changed on its own pages."""
        house, services = self.adguard.house(), self.adguard.call("blocked_services/get")["ids"] or []
        self.look_at_protection()
        updates, search = self.updates(), house["safe_search"]
        self.state["seen"] |= {
            "filtering": filtering["enabled"], "adult": house["adult"], "malware": house["malware"], "services": sorted(services),
            "safe_search": sorted(k for k, on in search.items() if on and k != "enabled") if search["enabled"] else [],
            "lists": [f["name"] for part in ("filters", "whitelist_filters") for f in filtering[part] or [] if f["enabled"]],
            "rules": self.own_rules(filtering), "version": updates and updates["installed"]["number"]}

    def look_at_protection(self) -> None:
        status = self.adguard.call("status")
        if status["version"] != self.adguard_version:
            self.adguard_version, self.services = status["version"], None
        rest = status["protection_disabled_duration"] / 1000
        self.protection = {"on": status["protection_enabled"], "until": int(time.time() + rest) if rest else None}
        self.state["seen"]["protection"] = self.protection["on"]

    def make_room(self) -> None:
        """AdGuard keeps its log for some days, however long it gets. Before it fills the router's
        storage, in which then nothing can be saved, it has to go."""
        def free() -> int:
            return shutil.disk_usage(self.config.state_file.parent).free

        # Again only if it has grown since: something else may be what fills the storage.
        if free() < min(ROOM, (self.state["left"] or 2 * ROOM) / 2) and time.monotonic() - self.emptied > 3600:
            self.emptied = time.monotonic()
            self.adguard.call("querylog_clear", {})
            self.state["left"] = free()
            self.history.add([("AdGuard", "Query log emptied: the router's storage was almost full", "The app itself")])

    def set_protection(self, on: bool, minutes: object) -> None:
        """AdGuard's main switch, the same as on its own page. AdGuard itself
        switches it on again after `minutes`."""
        body = {"enabled": on}
        if minutes is not None:
            if on or not 1 <= float(minutes) <= 1440:
                raise UserError("Choose a time of at most a day")
            body["duration"] = int(float(minutes) * 60_000)
        self.ask_first()
        with self.lock:
            try:
                self.adguard.call("protection", body)
            finally:  # it may have been switched although no answer came
                self.look_at_protection()
                self.problems.pop("protection", None)
                if not self.protection["on"]:
                    self.problems["protection"] = PROTECTION_OFF
                with contextlib.suppress(OSError):  # only the history needs it
                    self.save()

    # Profiles and services

    def show_library(self) -> dict:
        """All profiles and services as they were made, for the pages that change them."""
        services = sorted(self.known_services(again=True).values(), key=lambda s: s["name"].casefold())
        house = self.adguard.call("blocked_services/get")["ids"] or []
        with self.lock:
            says = {p["id"]: p["says"] for p in self.state["own"]["profiles"]}

            def shown(kind: str) -> list[dict]:
                return [{"id": s.id, "name": s.name, "own": s.own, "domains": s.domains, "users": library.users(self.all, kind, s.id)}
                        for s in getattr(self.all, kind).values()]

            return {"profiles": [{**p.look(), "written": says.get(p.id, p.says), "only": None if p.only is None else [s.id for s in p.only],
                                  "blocks": [s.id for s in p.blocks], "block_services": p.block_services, "users": self.users(p.id),
                                  "layer": {part: getattr(p, part) for part in profiles.FOLLOWS}} for p in self.profiles.values()],
                    "allowed": shown("allowed"), "blocked": shown("blocked"), "house": house,
                    "adguard": [{"id": s["id"], "name": s["name"], "group": s.get("group_id", "")} for s in services],
                    "pictures": profiles.pictures(), "start": self.all.start}

    def users(self, mode: str) -> list[str]:
        """The devices and schedules that name a profile."""
        there = [d["name"] for d in self.entries() if mode in (d["mode"], d["then"], d["resume"])]
        planned = lambda owner: any(c["mode"] == mode for c in owner["schedule"])
        return [*there, *(["House schedule"] if planned(self.state) else []),
                *(f"Schedule of {d['name']}" for d in self.entries() if planned(d))]

    @contextlib.contextmanager
    def change_library(self):
        """Change a person's profiles and services, and what follows from it, or nothing."""
        try:
            with self.change():
                yield self.state["own"]
                self.build()
        except profiles.ProfileError as exc:
            raise UserError(str(exc)) from exc

    def put_service(self, data: dict) -> None:
        if data.get("kind") not in library.KINDS:
            raise UserError("no such kind of service")
        with self.change_library() as own:
            library.put_service(own, self.all, data["kind"], data)

    def put_profile(self, data: dict) -> None:
        with self.change_library() as own:
            library.put_profile(own, self.all, data, set(self.known_services()))

    def remove_own(self, data: dict) -> None:
        kind, key = data.get("kind"), data.get("id")
        if kind not in library.EMPTY:
            raise UserError("no such kind")
        with self.change_library() as own:
            library.remove(own, self.all, kind, key)
            if kind == "profiles" and (names := self.users(key)):
                if data.get("instead") not in self.profiles.keys() - {key}:
                    raise UserError(f"{' and '.join(names)} {'use' if len(names) > 1 else 'uses'} this profile. Choose another for that first.")
                self.replace_profile(key, data["instead"])

    def replace_profile(self, old: str, new: str) -> None:
        for entry in self.entries():
            entry.update({k: new for k in ("mode", "then", "resume") if entry[k] == old})
            if entry["then"] == entry["mode"]:
                entry.update(until=None, then=None)  # a timer that would change nothing
        for owner in (*self.entries(), self.state):
            owner["schedule"] = tidy([{**c, "mode": new if c["mode"] == old else c["mode"]} for c in owner["schedule"]])

    def restore_library(self, data: dict) -> None:
        with self.change_library() as own:
            library.restore_all(own, self.built_in, data.get("file"))

    def clashes(self, data: dict) -> list[dict]:
        """For a profile that is being edited: see library.clashes()."""
        services, house = self.known_services(), self.adguard.call("blocked_services/get")["ids"] or []
        with self.lock:
            try:
                made = {"id": "", "name": "", "says": "-", "color": "", "picture": None, **library.draft(data, self.all, None)}
            except profiles.ProfileError as exc:
                raise UserError(str(exc)) from exc
            return library.clashes(profiles.parse(made, self.all.allowed, self.all.blocked), services, house)

    # The clock

    def schedule_of(self, device: dict, track: str = "profile") -> list[dict]:
        """What the device follows now: its own periods, then the shared ones."""
        plan = plan_of(device, track)
        if not self.state["schedules_on"] or not plan["follows"]:
            return []
        return merge(plan["schedule"], [] if device["mac"] == OTHERS else self.state[TRACKS[track]])

    def in_period(self, device: dict, track: str = "profile") -> bool:
        schedule = self.schedule_of(device, track)
        return bool(schedule) and around(schedule, time.time())[0][1] is not None

    def next_change(self, device: dict, track: str = "profile") -> dict | None:
        """What changes the current mode next: its timer or its schedule."""
        plan = plan_of(device, track)
        ends = [(plan["until"], plan["then"])] if plan["until"] else []
        if schedule := self.schedule_of(device, track):
            base, resume = plan["then"] or plan["mode"], plan["resume"]
            for at, change in around(schedule, time.time())[1]:
                mode, resume = step(base, resume, change)
                if mode != plan["mode"]:
                    ends.append((at, mode))
                    break
        return dict(zip(("at", "mode"), min(ends), strict=True)) if ends else None

    def follow_clock(self, track: str, now: float) -> dict[str, str]:
        """End timers and make scheduled changes. Returns what caused each, by history.compare()'s keys."""
        causes = {}
        for device in self.entries():
            plan, key = plan_of(device, track), history.key_of(device["mac"], track)
            if plan["until"] and plan["until"] <= now:
                plan.update(mode=plan["then"], until=None, then=None)
                causes[key] = "Timer"
            if schedule := self.schedule_of(device, track):
                at, change = around(schedule, now)[0]
                if at > plan["since"]:
                    mode, resume = step(plan["then"] or plan["mode"], plan["resume"], change)
                    plan.update(mode=mode, resume=resume, until=None, then=None, since=int(now))
                    clock = time.localtime(at)
                    own = any(c["at"] == clock.tm_hour * 60 + clock.tm_min for c in plan["schedule"])
                    causes[key] = "Its own schedule" if own else "House schedule"
        return causes

    def tick(self, full: bool) -> None:
        """End timers, make scheduled changes and follow devices to new addresses. With
        `full`, also repair AdGuard and look for problems. A schedule acts once, at
        each change: a mode set by hand later stays until the next change.

        The router has no clock of its own and may start with one that is behind. Then
        no change is later than `since`, and nothing happens until the clock is right."""
        if self.start_tick(full) and not full:
            self.start_tick(True)  # what has to do with AdGuard, once it is known to answer

    def follow_jump(self, now: float) -> None:
        """When the clock is put right, move what was done by the wrong one as far as the clock. What is
        later than now although nothing is put right was done by a clock that was ahead, before this
        started: no schedule would act until it is that late again."""
        (before, then), self.clocks = self.clocks, (now, time.monotonic())
        jump = now - before - (self.clocks[1] - then)
        if jumped := abs(jump) >= CLOCK_JUMP:
            self.began += jump
        elif self.clocks[1] < self.settled:
            return  # the router may have started with a clock that is behind, and get the time soon
        with self.lock:
            if jumped and self.state["note"]:
                self.state["note"]["until"] = int(now) + 86400
            for plan in (plan_of(d, track) for d in self.entries() for track in TRACKS):
                since = plan["since"]
                if jumped and (self.began <= since + jump <= now or jump < 0 and since > now):
                    by = jump
                elif since > now:
                    by = now - since
                else:
                    continue
                plan.update(since=min(int(since + by), int(now)), until=plan["until"] and int(plan["until"] + by))

    def start_tick(self, full: bool) -> bool:
        """Returns whether AdGuard has to hear of a change."""
        now, away = time.time(), None
        self.follow_jump(now)
        if full:
            try:
                self.ask_first()
            except UserError as exc:
                away = exc
        with self.lock:
            moved = self.look_at_network()
            if moved:  # AdGuard hears of it, and it is saved. One that changes its address all the time has to wait for the full round
                self.moves = [*(t for t in self.moves if t > time.monotonic() - 60), time.monotonic()]
                moved = len(self.moves) <= 6
            online, due = self.follow_clock("internet", now), self.follow_clock("profile", now)
            self.apply_internet(again=full)  # before AdGuard, which may be slow or away
            self.look_ahead()
            causes = dict.fromkeys(("filtering", "adult", "malware", "services", "safe_search", "lists", "rules"), "In AdGuard") | due | online
            causes |= {"version": "Update", "protection": "Timer" if (self.protection or {}).get("until") else "In AdGuard"}
            if not full:
                if due or online or moved or self.plugged:
                    self.save_or_say(causes, self.problems)
                return bool(due) or moved
            problems = {k: text for k, text in self.problems.items() if k == "internet"}
            if self.config.offloading:
                problems["offloading"] = ("The router's flow offloading is on. Traffic then passes by the firewall's rules, so a device whose internet is "
                                          "switched off keeps what is already running, and most traffic is not counted. Switch it off on the router's "
                                          "own page: Network > Firewall.")
            try:
                if away:
                    raise away
                self.repairs = threading.get_ident()
                self.make_room()
                self.sync()
                problems |= self.conflicts | self.strays | self.shared_addresses() | self.adguard_problems()
            except GivesWay:
                self.again = True
                self.save_or_say(causes, self.problems)
                return True
            except UserError as exc:
                problems["adguard"] = (f"{exc}. No profile can be switched until that is solved. If it stays, open the router's own "
                                       "page, System > Startup, and restart adguardhome.")
                self.protection = None
            except Exception as exc:  # a mistake in this program: show it, and keep the clock alive
                print(f"clock: {exc!r}", file=sys.stderr, flush=True)
                problems["app"] = f"Something in this app went wrong: {exc!r}. AdGuard keeps the last profiles."
            finally:
                self.repairs = None
            self.again = False
            self.save_or_say(causes, problems)
            if (note := self.state["note"]) and note["until"] > now:
                problems["note"] = note["text"]
            for text in problems.keys() - self.problems.keys():
                print(problems[text], file=sys.stderr, flush=True)
            self.problems = problems
        return False

    def save_or_say(self, causes: dict[str, str], problems: dict[str, str]) -> None:
        try:
            self.save(causes)
        except OSError as exc:
            problems["disk"] = (f"The app cannot save anything: {exc.strerror}. The internet can be switched, but what you change is lost when the "
                                "router restarts. If its storage is full, clear the query log in AdGuard: Settings > General settings.")

    def look_ahead(self) -> None:
        self.next_online = min((n["at"] for d in self.entries() if (n := self.next_change(d, "internet"))), default=float("inf"))

    def follow_internet(self) -> None:
        """The part of tick() that must be on time, whatever AdGuard does."""
        with self.promptly():
            causes = self.follow_clock("internet", time.time())
            self.apply_internet()
            self.look_ahead()
            self.save_or_say(causes, self.problems)

    def run_internet(self) -> None:
        while True:
            time.sleep(1)
            try:
                if time.time() >= self.next_online:
                    self.follow_internet()
            except Exception as exc:  # keep the clock alive
                print(f"clock: {exc!r}", file=sys.stderr, flush=True)

    def run_clock(self) -> None:
        beat = 0
        while True:
            try:
                # AdGuard is missed: see soon when it is back
                self.tick(full=beat % (5 if "adguard" in self.problems else 30) == 0 or self.again)
                if beat % 600 == 599:
                    self.look_around()
            except Exception as exc:  # keep the clock alive
                print(f"clock: {exc!r}", file=sys.stderr, flush=True)
            beat += 1
            time.sleep(1)

    def run_outside(self) -> None:
        """See whether there is internet: often while somebody has the page open or something is wrong."""
        before = ""
        while self.config.look_outside:
            try:
                joined = (self.router_status().get("uplink") or {}).get("name")
                now = outside.look(outside.Places(self.config.wan_device, joined, (self.config.address, 53), self.config.devices_folder))
            except Exception as exc:  # it says nothing then, which is no harm
                print(f"internet: {exc!r}", file=sys.stderr, flush=True)
                now = ""
            if not now or before:  # once may be chance
                self.outside = now
            before, self.looked = now, time.monotonic()
            self.look_now.clear()
            self.look_now.wait(5 if now else 300)

    # What the devices do

    def used(self, sums: dict[str, list[int]]) -> None:
        """From the firewall: bytes received and sent, by MAC address. Devices that nobody set up are counted together."""
        known, ours = {d["mac"] for d in self.state["devices"]}, {}
        for mac, both in sums.items():
            total = ours.setdefault(mac if mac in known else OTHERS, [0, 0])
            for i, n in enumerate(both):
                total[i] += n
        self.traffic.used(ours)

    def run_activity(self) -> None:
        beat = 0
        while True:
            time.sleep(COUNT_SECONDS)
            try:
                self.firewall.tend()
                if beat % 6 == 0:
                    with contextlib.suppress(UserError):  # the clock reports an AdGuard that does not answer
                        activity.count(self.adguard.call, self.traffic, {d["name"]: d["mac"] for d in self.entries()})
                if beat % 60 == 59:
                    self.traffic.save()
                if beat % (signs.EVERY // COUNT_SECONDS) == 0:
                    self.signs.look(time.monotonic())
            except Exception as exc:  # keep counting
                print(f"activity: {exc!r}", file=sys.stderr, flush=True)
            beat += 1

    def who(self, asked: str) -> str:
        """The key of a device's numbers, or of those of all together."""
        return asked if asked == activity.ALL else self.known_device(asked)["mac"]

    def show_traffic(self, query: dict[str, str]) -> dict:
        if (tier := query.get("tier")) not in activity.TIERS:
            raise UserError("no such numbers")
        return self.traffic.show(self.who(query.get("who", "")), tier)

    def show_lookups(self, query: dict[str, str]) -> dict:
        older = query.get("older", "")
        if not activity.valid_cursor(older):
            raise UserError("no such place in the log")
        who = self.who(query.get("who", ""))
        if not older:
            log = self.adguard.call("querylog/config")
            if not log["enabled"]:
                raise UserError("AdGuard keeps no log of what is looked up. To see it here, open AdGuard: Settings > General settings, and switch on the query log.")
            if log["anonymize_client_ip"]:
                raise UserError("AdGuard hides in its log which device looked something up. To see it here, open AdGuard: Settings > General settings, "
                                "and switch off Anonymize client IP.")
        found = activity.lookups(self.adguard.call, None if who == activity.ALL else self.known_device(who)["name"], older, query.get("blocked") == "1",
                                 {d["name"] for d in self.entries()}, self.known_services())
        with self.lock:
            hosts = {ip: host["name"] or ip for host in self.hosts.values() for ip in host["ips"]}
        for line in found["lines"]:  # which of the devices that nobody set up
            if line["who"] == OTHERS_NAME:
                line["host"] = hosts.get(line["ip"], line["ip"])
        return found

    # What is on the network

    def look_at_network(self) -> bool:
        """Read which device has which address. True if that changes the address of one
        that is set up. One that is away keeps its own, unless another device gets it."""
        def placed() -> dict[str, list[str] | None]:
            now = self.addresses()
            return {d["mac"]: now.get(d["mac"]) for d in self.state["devices"]}

        before, hosts = placed(), self.read_network()
        claimed = {ip for host in hosts.values() for ip in host["ips"]}
        for device in self.state["devices"]:
            device["ips"] = hosts.get(device["mac"], {}).get("ips") or [ip for ip in device["ips"] if ip not in claimed]
        self.hosts = hosts
        found, connected = links.read(self.config.devices_folder, self.config.lan_device)
        here = hosts.keys() | {d["mac"] for d in self.state["devices"]}
        self.links = {mac: link for mac, link in (self.links | found).items() if link in connected and mac in here}
        self.plugged = [d for d in self.state["devices"] if self.links.get(d["mac"], d.get("link")) != d.get("link")]
        for device in self.plugged:
            device["link"] = self.links[device["mac"]]
        return placed() != before

    def read_network(self) -> dict[str, dict]:
        """From the DHCP server's leases, and the kernel's table of who has just been
        heard from, which also has those with a fixed address."""
        found: dict[str, dict] = {}

        def add(mac: str, text: str, name: str = "") -> None:
            with contextlib.suppress(ValueError):
                ip = ipaddress.IPv4Address(text)
                if ip in self.config.lan.network and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac := mac.lower()):
                    host = found.setdefault(mac, {"ips": [], "name": ""})
                    host["ips"] = sorted({*host["ips"], str(ip)})
                    host["name"] = host["name"] or name[:40]

        with contextlib.suppress(FileNotFoundError):  # until the first lease
            for line in self.config.leases.read_text(errors="replace").splitlines():
                match line.split():
                    case [_, mac, ip, name, *_]:
                        add(mac, ip, "" if name == "*" else name)
        for line in self.config.neighbours.read_text().splitlines()[1:]:
            match line.split():
                case [ip, _, flags, mac, *_] if int(flags, 16) & 2:  # it has answered
                    add(mac, ip)
        return found

    # What the parent does

    def modes_of(self, track: object) -> dict | tuple:
        if track not in TRACKS:
            raise UserError("no such setting")
        return self.profiles if track == "profile" else INTERNET

    def set_modes(self, changes: object, track: str = "profile") -> None:
        if not isinstance(changes, list) or not changes:
            raise UserError("nothing to change")
        modes = self.modes_of(track)
        with self.change(adguard=track == "profile"):
            for item in changes:
                device = self.known_device(item.get("mac"))
                plan = plan_of(device, track)
                mode, then = item.get("mode"), item.get("then")
                if mode not in modes or then not in (None, *modes):
                    raise UserError("That profile is no longer there. Open this page again.")
                until = None
                if item.get("minutes") is not None:
                    until = time.time() + 60 * float(item["minutes"])
                elif item.get("until") is not None:
                    until = float(item["until"])
                if until is not None and not time.time() < until < time.time() + 7 * 86400:
                    raise UserError("The end time must be within the next 7 days")
                if until is not None and then is None:
                    then = plan["mode"] if plan["mode"] != mode else next(
                        i for i in ((self.default,) if track == "profile" else ()) + (*modes,) if i != mode)
                plan.update(mode=mode, until=until and int(until), then=until and then,
                            since=int(time.time()))
                if not self.in_period(device, track):
                    plan["resume"] = None  # chosen by hand, with no period to end

    def set_schedule(self, data: dict) -> None:
        """Set a device's own schedule, or the shared one. It acts from its next
        change on."""
        changes, track = data["changes"], data.get("track", "profile")
        modes = self.modes_of(track)
        times = [c["at"] for c in changes]
        if (len(set(times)) != len(times) or any(type(t) is not int or not 0 <= t < 1440 for t in times)
                or any(c["mode"] not in (None, *modes) for c in changes)):
            raise UserError("Each change needs a time of its own and a mode")
        clean = tidy(sorted(({"at": c["at"], "mode": c["mode"]} for c in changes), key=lambda c: c["at"]))
        with self.change(adguard=track == "profile"):
            if data["mac"] == "all":
                self.state[TRACKS[track]] = clean
                touched = self.state["devices"]
            else:
                device = self.known_device(data["mac"])
                plan_of(device, track).update(schedule=clean, follows=bool(data["follows"]))
                touched = [device]
            self.start_afresh(touched, track)

    def switch_schedules(self, on: bool) -> None:
        """Those of the profiles and those of the internet. As the internet's do not need AdGuard,
        an AdGuard that is away does not stand in the way: the clock brings it the profiles later."""
        with self.change(adguard=False):
            self.state["schedules_on"] = on
            for track in TRACKS:
                self.start_afresh(self.entries(), track)
        self.again = True

    def start_afresh(self, devices: list[dict], track: str) -> None:
        """After a schedule is edited or switched, only its later changes count. The
        exception is a period that a device was in and that is now over or gone: it
        ends. With schedules off nothing ends, and `resume` waits."""
        for device in devices:
            plan = plan_of(device, track)
            plan["since"] = int(time.time())
            if plan["resume"] and self.state["schedules_on"] and plan["follows"] and not self.in_period(device, track):
                plan["then" if plan["until"] else "mode"] = plan["resume"]
                plan["resume"] = None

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
            elif mac in self.hosts:
                mode = data.get("mode", self.default)
                if mode not in self.profiles:
                    raise UserError("That profile is no longer there. Open this page again.")
                self.state["devices"].append(new_entry(mac, name, mode) | {"ips": self.hosts[mac]["ips"]})
            else:
                raise UserError("That device is not on the network now. Connect it to the Wi-Fi and try again.", HTTPStatus.NOT_FOUND)
        if self.pairing and self.pairing["mac"] == mac:
            self.pairing = None

    def remove_device(self, mac: object) -> None:
        with self.change():
            if mac == OTHERS:
                raise UserError("This one stays")
            self.state["devices"].remove(device := self.known_device(mac))
        self.traffic.forget(device["mac"])

    # Pairing

    def start_pairing(self) -> None:
        with self.lock:
            self.pairing = {"code": f"{secrets.randbelow(10**6):06}", "ip": None, "mac": None,
                            "ends": int(time.time()) + CODE_SECONDS, "tries": {}}

    def current_pairing(self) -> dict | None:
        if self.pairing and self.pairing["ends"] < time.time():
            self.pairing = None
        return self.pairing

    def claim(self, ip: str, code: object) -> None:
        with self.lock:
            if ipaddress.ip_address(ip) not in self.config.lan.network:
                raise UserError("Open this page on the device you are setting up, connected to the router's own network")
            pairing = self.current_pairing()
            if not pairing or pairing["ip"]:
                raise UserError("No code is waiting. Ask for a new one.")
            tries = pairing["tries"][ip] = pairing["tries"].get(ip, 0) + 1
            if tries > CODE_TRIES:
                raise UserError("Too many wrong codes from this device. Ask for a new one.", HTTPStatus.TOO_MANY_REQUESTS)
            if not hmac.compare_digest(pairing["code"], re.sub(r"\D", "", str(code), flags=re.ASCII)):
                raise UserError("That is not the code. Check it and try again.")
            self.again |= self.look_at_network()  # the router knows this device by now: it has just spoken to it
            mac = self.mac_of(ip)
            if not mac:
                raise UserError(f"Two devices have the address of this one, {ip}. Switch its Wi-Fi off and on, and try again.")
            pairing.update(ip=ip, mac=mac)

    # Logging in

    @property
    def password(self) -> str:
        """The one chosen in the app, or else the first one, in /etc/config/adguard-profiles."""
        return self.state["password"] or self.config.password

    def check_password(self, ip: str, password: object, wrong: UserError) -> None:
        now = time.monotonic()
        with self.lock:
            self.failed_logins = {who: kept for who, times in self.failed_logins.items() if (kept := [t for t in times if t > now - 3600])}
            mine = self.failed_logins.get(ip, [])
            if len([t for t in mine if t > now - 300]) >= GUESSES:
                raise UserError("Too many tries. Wait five minutes.", HTTPStatus.TOO_MANY_REQUESTS)
            if sum(map(len, self.failed_logins.values())) >= ALL_GUESSES:
                raise UserError("Too many wrong PINs were typed in this house. Wait an hour, or use a phone that is logged in.", HTTPStatus.TOO_MANY_REQUESTS)
            if not hmac.compare_digest(str(password).encode(), self.password.encode()):
                self.failed_logins[ip] = [*mine, now]
                raise wrong
            self.failed_logins.pop(ip, None)

    def log_in(self, ip: str, password: object) -> str:
        now, token = time.time(), secrets.token_urlsafe(32)
        with self.lock:
            self.check_password(ip, password, UserError("That PIN is not right", HTTPStatus.UNAUTHORIZED))
            sessions = self.state["sessions"]
            for key in [k for k, ends in sessions.items() if ends < now]:
                del sessions[key]
            sessions[self.session(token)] = int(now + SESSION_SECONDS)
            with contextlib.suppress(OSError):  # a full disk must not keep anyone out
                self.save()
        return token

    def change_password(self, ip: str, data: dict) -> str:
        """Log every device out except this one, which gets a new session."""
        new, token = data.get("new"), secrets.token_urlsafe(32)
        with self.lock:
            self.check_password(ip, data.get("password"), UserError("The PIN you use now is not that one"))
            if not isinstance(new, str) or not PIN.fullmatch(new):
                raise UserError("The new PIN needs 6 digits")
            before = self.state["password"], self.state["sessions"]
            self.state["password"] = new
            self.state["sessions"] = {self.session(token): int(time.time() + SESSION_SECONDS)}
            try:
                self.save()
            except OSError as exc:
                self.state["password"], self.state["sessions"] = before
                raise UserError(f"The PIN is as before: the router could not save it ({exc.strerror})", HTTPStatus.INTERNAL_SERVER_ERROR) from exc
        return token

    def change_other_password(self, ip: str, of: object, typed: object, new: object) -> None:
        """Of AdGuard's pages, with this app's PIN, or of the router, with the one it has now. router.py does it."""
        if of not in self.state["changed"]:
            raise UserError("There is no such password")
        if of == "adguard":
            self.check_password(ip, typed, UserError("The PIN is not that one"))
        if why := passwords.wrong(new, of):
            raise UserError(f"The new password {why}")
        said = self.ask_router({"do": "password", "of": of, "old": str(typed), "new": passwords.hashed(new)}, PASSWORD_SECONDS)
        if not said["ok"]:
            raise UserError(f"{said['text']}. Nothing was changed.")
        with self.lock:
            self.state["changed"][of] = int(time.time())
            with contextlib.suppress(OSError):  # it is changed; only the history does not say so
                self.save()

    def logged_in(self, token: str) -> bool:
        return self.state["sessions"].get(self.session(token), 0) > time.time()

    def session(self, token: str) -> str:
        """What is kept of a session. With another PIN, none is valid."""
        return hmac.new(self.password.encode(), token.encode(), "sha256").hexdigest()

    def forget_password(self) -> None:
        """Back to the one in /etc/config/adguard-profiles."""
        self.state["password"] = None
        self.save()

    def log_out(self, token: str) -> None:
        with self.lock:
            self.state["sessions"].pop(self.session(token), None)
            with contextlib.suppress(OSError):  # a full disk must not keep anyone in
                self.save()

    # Updates, which another program makes: see updater.py

    def updates(self) -> dict | None:
        """The installed version and the others, or None if install.sh was not used."""
        request, status = self.config.update_request, self.config.update_status
        if not status.exists():
            return None
        try:
            found = json.loads(status.read_text())
        except (OSError, ValueError):
            return None  # damaged; the updater writes a new one
        if not found["installed"]:
            return None  # the first installation has not succeeded yet
        doing, waiting = found["doing"], None
        with contextlib.suppress(FileNotFoundError):
            waiting = time.time() - request.stat().st_mtime
        busy = bool(doing and doing["since"] > time.time() - UPDATE_SECONDS)
        if waiting is not None and waiting > REQUEST_SECONDS and not busy:
            found["problem"] = ("The updater does not answer. On the router's own page, open System > Startup and start adguard-profiles-update. "
                                "If it is not there, run the app's installation again.")
        return {**found, "busy": busy or (waiting is not None and waiting <= REQUEST_SECONDS)}

    def ask_updater(self, data: dict) -> None:
        now = self.updates()
        if not now:
            raise UserError("This app was not installed with install.sh, so it cannot update itself")
        if now["busy"]:
            raise UserError("The updater is still busy. Try again in a minute.", HTTPStatus.CONFLICT)
        wanted = {"check": {}, "to": {"hash": str(data.get("hash"))}}
        if data.get("do") not in wanted:
            raise UserError("no such request")
        request = self.config.update_request
        temporary = request.with_suffix(".new")
        temporary.write_text(json.dumps({"do": data["do"], **wanted[data["do"]]}))
        temporary.replace(request)
        # adguard-profiles-update.init waits for this event, and starts the updater with the rights that this app lacks.
        if why := send_event("adguard-profiles.update"):
            request.unlink(missing_ok=True)
            raise UserError(f"The updater could not be started: {why}", HTTPStatus.BAD_GATEWAY)

    # What only root may do to the router: see router.py

    def ask_router(self, request: dict, seconds: float = 0) -> dict | None:
        """Leave a request, and wait so long for what comes of it."""
        request, place = request | {"id": secrets.token_hex(8)}, self.config.router_request
        temporary = place.with_suffix(".new")
        with open(private(temporary, os.O_TRUNC), "w") as f:
            f.write(json.dumps(request))
        temporary.replace(place)
        if why := send_event("adguard-profiles.router"):
            place.unlink(missing_ok=True)
            raise UserError(f"Nothing was changed: the app's helper on the router could not be started. {why}", HTTPStatus.BAD_GATEWAY)
        end, again = time.monotonic() + seconds, time.monotonic() + 2
        while time.monotonic() < end:
            if (result := self.router_status().get("result")) and result["id"] == request["id"]:
                return result
            if place.exists() and time.monotonic() > again:  # it may have been about to end when it was called
                send_event("adguard-profiles.router")
                again = time.monotonic() + 2
            time.sleep(.1)
        if seconds:
            place.unlink(missing_ok=True)
            raise UserError("The app's helper on the router does not answer, so this may be done or not. Load this page again to see. "
                            "If it stays so: on the router's own pages, System > Startup, restart adguard-profiles-router.", HTTPStatus.GATEWAY_TIMEOUT)
        return None

    def router_status(self) -> dict:
        try:
            return json.loads(self.config.router_status.read_text())
        except (OSError, ValueError):  # it has not looked yet
            return {}

    def router_view(self) -> dict:
        """The router's network, for the page: where the app is found from either side, and what else is in the house."""
        found = self.router_status()
        front, heard = found.get("front"), (found.get("wifi") or {}).get("at") or 0
        return {"crowded": [] if heard > time.time() - LISTENED_SECONDS else self.signs.full_bands(time.monotonic()),
                "network": str(self.config.lan.network), "own": str(self.config.lan.ip), "free": found.get("free", []), "clash": found.get("clash", []),
                "inside": [f"http://{ip}:{self.config.port}" for ip in (self.config.lan.ip, self.config.address)],
                "outside": [f"http://{front.partition('/')[0]}:{self.config.port}"] if front and found.get("open") else [],
                "doing": self.router_does(found), "doing_for": int(time.time() - found["doing"]["since"]) if self.router_does(found) else 0, **{key: found.get(key) for key in ("wifi", "uplink", "said")}}

    def router_does(self, found: dict) -> str | None:
        doing = found.get("doing")
        return doing["what"] if doing and doing["since"] > time.time() - DOING_SECONDS else None

    def move_network(self, to: object) -> None:
        if to not in self.router_status().get("free", []):
            raise UserError("That one is not free any more. Choose another.")
        self.start_on_router({"do": "move", "to": to})

    def start_on_router(self, request: dict) -> None:
        """What takes long, or cuts this app off. The page sees in the router's status what comes of it."""
        if self.router_does(self.router_status()):
            raise UserError("The router is still busy with something else. Try again in a minute.", HTTPStatus.CONFLICT)
        said = self.ask_router(request, ANSWER_SECONDS)
        if not said["ok"]:
            raise UserError(said["text"], HTTPStatus.CONFLICT)

    def look_around(self) -> None:
        """Now and then: something may have come into the house that has the addresses of this router's network."""
        if self.router_status().get("at", time.time()) < time.time() - LOOK_SECONDS and not self.config.router_request.exists():
            self.ask_router({"do": "look"})

    # What the pages show

    def source(self, ip: str, browser: str) -> str:
        """Where a change made from this address comes from. Everyone has the same
        password, so the device is the nearest there is to a name."""
        with self.lock:
            mac = self.mac_of(ip)
            device = self.device(mac)
            name = device["name"] if device else self.hosts.get(mac, {}).get("name")
        machine = next((is_ for says, is_ in MACHINES.items() if says in browser), "")
        return f"From {name}" if name else f"From {ip}" + (f" ({machine})" if machine else "")

    def view(self) -> dict:
        updates, place = self.updates(), self.router_view()
        if self.looked < time.monotonic() - 30:
            self.look_now.set()
        with self.lock:
            now = self.addresses()
            hosts = self.hosts
            devices = [{**d, "ip": next(iter(now.get(d["mac"], [])), None), "next": self.next_change(d), "day": self.schedule_of(d),
                        "internet": {**d["internet"], "next": self.next_change(d, "internet"), "day": self.schedule_of(d, "internet")},
                        "use": self.traffic.today(d["mac"]), "link": self.links.get(d["mac"]) or d.get("link"), "linked": d["mac"] in self.links} for d in self.entries()]
            strangers = [{"mac": mac, "ip": now[mac][0], "name": hosts[mac]["name"], "link": self.links.get(mac)}
                         for mac in hosts if not self.device(mac) and now.get(mac)]
            pairing = self.current_pairing()
            if pairing:
                pairing = {k: pairing[k] for k in ("code", "ip", "mac", "ends")}
                pairing |= {"host_name": hosts.get(pairing["mac"], {}).get("name", ""), "link": self.links.get(pairing["mac"])}
            return {"version": VERSION, "profiles": [p.look() for p in self.profiles.values()],
                    "default": self.default, "devices": devices[:-1], "others": devices[-1], "schedules_on": self.state["schedules_on"],
                    "schedule": self.state["schedule"], "internet_schedule": self.state["internet_schedule"],
                    "clock": time.localtime().tm_hour * 60 + time.localtime().tm_min, "strangers": strangers,
                    "pairing": pairing, "problems": [*filter(None, [self.outside, self.signs.of_cable(time.monotonic())]), *self.problems.values()],
                    "setup_url": place["inside"][1] + "/setup", "router": place, "protection": self.protection,
                    "changed": self.history.entries[-1:], "adguard": self.adguard_page(),
                    "installed": updates and {**updates["installed"], "newer": len(updates["newer"])}}

    def adguard_page(self) -> str:
        """Where a browser finds AdGuard. On this router: only the port, at the address that the app was opened at."""
        url = urllib.parse.urlsplit(self.config.adguard_url)
        return f":{url.port or 80}" if url.hostname in ("127.0.0.1", "localhost", str(self.config.lan.ip)) else self.config.adguard_url

    def device_view(self, ip: str) -> dict:
        """What a device may see about itself: its name, profile and internet, and the next change of each."""
        with self.lock:
            mac = self.mac_of(ip)
            device = self.device(mac) if mac else None
            if not device:
                pairing = self.current_pairing()
                return {"known": False, "waiting": bool(mac and pairing and pairing["mac"] == mac)}
            after, online = self.next_change(device), self.next_change(device, "internet")
            return {"known": True, "name": device["name"], "profile": self.profiles[device["mode"]].look(),
                    "next": after and {"at": after["at"], "name": self.profiles[after["mode"]].name},
                    "internet": {"mode": device["internet"]["mode"], "next": online}}


class Handler(BaseHTTPRequestHandler):
    modes: Modes  # set in main()
    server_version = "adguard-profiles"
    sys_version = ""
    timeout = 20

    def log_message(self, *args) -> None:  # no log of who opened what
        pass

    def send(self, status: int, body: bytes, kind: str, cookie: str | None = None,
             cache: str = "no-store", save_as: str | None = None) -> None:
        self.send_response(status)
        if save_as:
            self.send_header("Content-Disposition", f'attachment; filename="{save_as}"')
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         f"connect-src 'self' http://{self.modes.config.address}:{self.modes.config.port}")  # router.js, when its own address goes
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def reply(self, data: dict, status: int = 200, cookie: str | None = None) -> None:
        self.send(status, json.dumps(data).encode(), "application/json", cookie)

    @property
    def token(self) -> str:
        found = re.search(r"(?:^|;\s*)profiles_session=([\w-]+)", self.headers.get("Cookie", ""))
        return found[1] if found else ""

    def body(self, longest: int) -> object:
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= longest:
            self.close_connection = True
            raise UserError("too much data", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        data = self.rfile.read(length)
        try:
            return json.loads(data)
        except ValueError as exc:
            raise UserError("that is not JSON") from exc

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
        path, _, query = self.path.partition("?")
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
        elif path == "/api/history":
            self.need_login()
            self.reply({"history": self.modes.history.entries[::-1]})
        elif path in ("/api/traffic", "/api/lookups"):
            self.need_login()
            show = self.modes.show_traffic if path == "/api/traffic" else self.modes.show_lookups
            self.reply(show(dict(urllib.parse.parse_qsl(query))))
        elif path == "/api/library":
            self.need_login()
            self.reply(self.modes.show_library())
        elif path == "/api/library/file":
            self.need_login()
            state = self.modes.state
            self.send(200, json.dumps(library.save_all(state["own"], state["kept"]), indent=1).encode(), "application/json",
                      save_as="adguard-profiles.json")
        else:
            self.reply({"error": "no such page"}, 404)

    def need_login(self) -> None:
        if not self.modes.logged_in(self.token):
            raise UserError("Log in first", HTTPStatus.UNAUTHORIZED)

    def reply_logged_in(self, token: str) -> None:
        self.reply({"ok": True}, cookie=f"profiles_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}")

    def post(self) -> None:
        modes, ip = self.modes, self.client_address[0]
        # A page on another site cannot send this type without asking first.
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            raise UserError("send JSON", HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
        if known := self.path not in ("/api/login", "/api/claim"):
            self.need_login()
        data = self.body(MAX_BODY if known else MAX_STRANGER)
        if not isinstance(data, dict):
            raise UserError("send a JSON object")
        # The internet's switches and schedules wait for nothing that has to do with AdGuard.
        fast = known and (data.get("track") == "internet" or self.path == "/api/schedules")
        with modes.promptly() if fast else contextlib.nullcontext():
            BY.set(modes.source(ip, self.headers.get("User-Agent", "")))
        if self.path == "/api/login":
            return self.reply_logged_in(modes.log_in(ip, data.get("password")))
        if self.path == "/api/claim":
            modes.claim(ip, data.get("code"))
            return self.reply({"ok": True})
        if self.path == "/api/password":
            return self.reply_logged_in(modes.change_password(ip, data))
        actions = {
            "/api/modes": lambda: modes.set_modes(data.get("changes"), data.get("track", "profile")),
            "/api/schedule": lambda: modes.set_schedule(data),
            "/api/schedules": lambda: modes.switch_schedules(bool(data["on"])),
            "/api/protection": lambda: modes.set_protection(bool(data["on"]), data.get("minutes")),
            "/api/devices/put": lambda: modes.put_device(data),
            "/api/other-password": lambda: modes.change_other_password(ip, data.get("of"), data.get("password"), data.get("new")),
            "/api/network": lambda: modes.move_network(data.get("to")),
            "/api/measure": lambda: modes.start_on_router({"do": "measure"}),
            "/api/channels": lambda: modes.start_on_router({"do": "channels", "channels": data.get("channels")}),
            "/api/uplink": lambda: modes.start_on_router({"do": "join", **{key: data.get(key) for key in ("name", "band", "password")}}),
            "/api/devices/remove": lambda: modes.remove_device(data.get("mac")),
            "/api/pairing/start": modes.start_pairing,
            "/api/pairing/stop": lambda: setattr(modes, "pairing", None),
        }
        changes = {
            "/api/library/profile": modes.put_profile,
            "/api/library/service": modes.put_service,
            "/api/library/remove": modes.remove_own,
            "/api/library/restore": modes.restore_library,
        }
        if self.path in changes:
            changes[self.path](data)
            return self.reply({"library": modes.show_library(), "state": modes.view()})
        if self.path == "/api/library/clashes":
            return self.reply({"clashes": modes.clashes(data)})
        if self.path == "/api/library/read":
            domains, wrong = profiles.read_list(str(data["text"]))
            return self.reply({"domains": domains, "wrong": wrong})
        if self.path == "/api/updates":
            modes.ask_updater(data)
            return self.reply({"updates": modes.updates()})
        if self.path == "/api/logout":
            modes.log_out(self.token)
            return self.reply({"ok": True}, cookie="profiles_session=; Path=/; Max-Age=0")
        if self.path not in actions:
            raise UserError("no such action", HTTPStatus.NOT_FOUND)
        actions[self.path]()
        with modes.promptly() if fast else contextlib.nullcontext():
            answer = modes.view()
        return self.reply(answer)


class Server(ThreadingHTTPServer):
    """Limits what one device, and one side of the router, can hold open. Without
    that a child's device could use up all connections, and stop the clock too."""
    daemon_threads = True

    def __init__(self, config: Config):
        self.children = config.lan.network
        self.open: dict[socket.socket, tuple[str, float]] = {}
        self.guard = threading.Lock()
        super().__init__(("0.0.0.0", config.port), Handler)

    def server_bind(self) -> None:
        """As HTTPServer does, but without looking up a name for this machine: that
        takes long while there is no internet."""
        TCPServer.server_bind(self)
        self.server_name, self.server_port = "adguard-profiles", self.server_address[1]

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

    def handle_error(self, request: object, client_address: tuple) -> None:
        """A device that goes away in the middle is no error."""
        if not isinstance(sys.exception(), OSError):
            super().handle_error(request, client_address)

    def service_actions(self) -> None:
        """Twice a second and after each connection: end those that take too long."""
        with self.guard:
            for request, (_, since) in self.open.items():
                if since < time.monotonic() - CONNECTION_SECONDS:
                    with contextlib.suppress(OSError):
                        request.shutdown(socket.SHUT_RDWR)


def main() -> int:
    action = sys.argv[1:]
    if action not in ([], ["check"], ["remove"], ["forget-pin"]):
        print(__doc__, file=sys.stderr)
        return 2
    config = Config.from_env()
    try:
        catalog = profiles.Profiles.load(config.profiles_file)
    except profiles.ProfileError as exc:
        raise SystemExit(str(exc)) from exc
    if action == ["check"]:  # for updater.py, before it touches the version that runs
        print(f"The settings are complete. The built-in profiles: {', '.join(p.name for p in catalog.by_id.values())}")
        return 0
    modes = Handler.modes = Modes(config, AdGuard(config), catalog)
    if action == ["remove"]:
        try:
            modes.leave_adguard()
        except UserError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    if action == ["forget-pin"]:
        BY.set("On the router")
        modes.forget_password()
        return 0
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    threading.stack_size(THREAD_STACK)
    http.client._MAXLINE = 4096  # of a header. Python takes 100 of 64 kB from anyone, and keeps them in memory
    try:
        server = Server(config)
        for work in (modes.run_internet, modes.run_clock, modes.run_activity, modes.run_outside):
            threading.Thread(target=work, daemon=True).start()
        print(f"listening on port {config.port}", flush=True)
        server.serve_forever()
    finally:  # nobody is left to give the internet back
        for leave in (modes.firewall.leave, modes.traffic.save):
            try:
                leave()
            except (internet.FirewallError, OSError) as exc:
                print(f"stopping: {exc}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
