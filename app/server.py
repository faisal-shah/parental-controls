#!/usr/bin/env python3
"""Modes: switch each device between study, kid and no filter ("off") in
AdGuard Home.

Runs next to AdGuard Home, outside the children's router. AdGuard does the
filtering; this program keeps one AdGuard client per device, with the mode's tag
and settings and the device's current addresses. If it stops, AdGuard keeps the
last modes.

    server.py                 run; settings come from the environment (README.md)
    server.py hash-password   turn a password into the MODES_PASSWORD_HASH value

Needs Python 3.11 or later and nothing else.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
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

STATIC = Path(__file__).resolve().parent / "static"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/setup": ("setup.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/setup.js": ("setup.js", "text/javascript; charset=utf-8"),
    "/nunito.woff2": ("nunito.woff2", "font/woff2"),
    "/icon.png": ("icon.png", "image/png"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
}

# A mode is AdGuard's client tag, which the study rule looks for, plus settings.
MODES = {
    "study": {"tags": ["user_child"], "use_global_settings": True, "filtering_enabled": True},
    "kid": {"tags": ["user_regular"], "use_global_settings": True, "filtering_enabled": True},
    "off": {"tags": ["user_admin"], "use_global_settings": False, "filtering_enabled": False},
}
DEFAULT = "study"
OTHERS = "others"  # stands in for a MAC address: every device nobody has set up
OTHERS_NAME = "Everything else"
# A client no device has, to ask AdGuard what study mode blocks. From the
# addresses reserved for documentation.
PROBE_NAME, PROBE_IP = "Study mode check", "192.0.2.1"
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
    password_hash: str
    state_file: Path
    listen: str
    port: int
    setup_host: str
    study_sites: Path

    @classmethod
    def from_env(cls) -> Config:
        env = os.environ
        needed = ("ADGUARD_URL", "ADGUARD_USER", "ADGUARD_PASSWORD", "ROUTER_IP",
                  "CHILDREN_NET", "MODES_PASSWORD_HASH")
        missing = [name for name in needed if not env.get(name)]
        if missing:
            raise SystemExit(f"set {', '.join(missing)} in the environment")
        if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{64}", env["MODES_PASSWORD_HASH"]):
            raise SystemExit("MODES_PASSWORD_HASH must come from: server.py hash-password")
        try:
            return cls(
                env["ADGUARD_URL"].rstrip("/"), env["ADGUARD_USER"], env["ADGUARD_PASSWORD"],
                ipaddress.IPv4Address(env["ROUTER_IP"]), ipaddress.IPv4Network(env["CHILDREN_NET"]),
                env["MODES_PASSWORD_HASH"],
                Path(env.get("STATE_DIRECTORY", ".")) / "modes.json",
                env.get("MODES_LISTEN", "0.0.0.0"), int(env.get("MODES_PORT", "80")),
                env.get("SETUP_HOST", "setup.home.arpa"),
                Path(env.get("STUDY_SITES", STATIC.parent.parent / "whitelist" / "study-mode.json")))
        except ValueError as exc:
            raise SystemExit(f"bad setting: {exc}") from exc


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{digest.hex()}"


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


def clean_name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not 1 <= len(name) <= 40:
        raise UserError("Give a name of 1 to 40 letters")
    return name


class Modes:
    """The devices and their modes, and what AdGuard is told."""

    def __init__(self, config: Config, adguard: AdGuard):
        self.config, self.adguard = config, adguard
        self.lock = threading.RLock()
        self.pairing: dict | None = None
        self.problems: dict[str, str] = {}
        self.failed_logins: dict[str, list[float]] = {}
        self.state = {"devices": [], "others": new_entry(OTHERS, OTHERS_NAME, DEFAULT), "schedules_on": True, "schedule": [],
                      "managed": [], "sessions": {},
                      "hosts": {}, "hosts_at": 0}
        if config.state_file.exists():
            self.state.update(json.loads(config.state_file.read_text()))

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

    @staticmethod
    def client(name: str, mode: str, ids: list[str]) -> dict:
        off = mode == "off"
        return {"name": name, "ids": sorted(ids), "upstreams": [],
                "use_global_blocked_services": not off, "blocked_services": [],
                "parental_enabled": not off, "safebrowsing_enabled": not off,
                "safe_search": {"enabled": not off}, **MODES[mode]}

    def wanted(self) -> dict[str, dict]:
        now = self.addresses()
        clients = {
            OTHERS_NAME: self.client(OTHERS_NAME, self.state["others"]["mode"],
                                     [str(self.config.children_net), str(self.config.router)]),
            PROBE_NAME: self.client(PROBE_NAME, "study", [PROBE_IP])}
        for d in self.state["devices"]:
            clients[d["name"]] = self.client(d["name"], d["mode"], [d["mac"], *now.get(d["mac"], [])])
        return clients

    def sync(self) -> None:
        """Make AdGuard's clients match. Leaves clients it did not create alone."""
        with self.lock:
            wanted = self.wanted()
            existing = {c["name"]: c for c in (self.adguard.call("clients") or {}).get("clients") or []}
            managed = set(self.state["managed"])
            for name in wanted.keys() & existing.keys() - managed:
                if name not in (OTHERS_NAME, PROBE_NAME):
                    raise UserError(f"AdGuard already has a client called {name}. "
                                    "Use another name, or remove it in AdGuard.")
            for name in managed & existing.keys() - wanted.keys():
                self.adguard.call("clients/delete", {"name": name})

            def same(name: str) -> bool:
                have, want = existing[name], wanted[name]
                keys = ("tags", "use_global_settings", "use_global_blocked_services",
                        "filtering_enabled")
                return (sorted(i.lower() for i in have["ids"]) == want["ids"]
                        and all(have.get(k) == want[k] for k in keys))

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

    def study_rule(self) -> str:
        """The rule AdGuard applies to an unlisted site in study mode, or nothing."""
        query = urllib.parse.urlencode({"name": "not-on-the-study-list.example",
                                        "client": PROBE_IP})
        answer = self.adguard.call(f"filtering/check_host?{query}") or {}
        if not str(answer.get("reason", "")).startswith("Filtered"):
            return ""
        return next((r["text"] for r in answer.get("rules") or []), "")

    def explain(self) -> dict:
        """What each mode does now, from AdGuard's settings."""
        call = self.adguard.call
        lists, services, search = (call(p) for p in ("filtering/status", "blocked_services/get", "safesearch/status"))
        names = {s["id"]: s["name"] for s in call("blocked_services/all")["blocked_services"]}
        upstream = call("dns_info")["upstream_dns"]
        known = next(((name, blocks) for name, (blocks, servers) in UPSTREAMS.items()
                      if upstream and set(upstream) <= servers), None)
        found = re.search(r"denyallow=([^,]+)", self.study_rule())
        live = set(found[1].split("|")) if found else set()

        def opens(domain: str) -> bool:
            labels = domain.split(".")
            return any(".".join(labels[i:]) in live for i in range(len(labels)))

        sites = [{"name": site["name"], "domains": [d for d in site["domains"] if opens(d)],
                  "missing": [d for d in site["domains"] if not opens(d)]}
                 for site in json.loads(self.config.study_sites.read_text())]
        named = {d for site in sites for d in site["domains"]}
        return {
            "default": self.state["others"]["mode"], "sites": sites, "other": sorted(live - named), "study_works": bool(live),
            "lists": [{"name": f["name"], "rules": f["rules_count"]} for f in lists["filters"] or []
                      if f["enabled"] and lists["enabled"]],
            "own_rules": len([r for r in lists["user_rules"] or [] if r and "ctag=user_child" not in r
                              and not r.startswith(("!", "#"))]),
            "services": sorted((names.get(i, i) for i in services["ids"] or []), key=str.casefold),
            "services_pause": len(services["schedule"]) > 1,
            "adult": call("parental/status")["enabled"], "malware": call("safebrowsing/status")["enabled"],
            "safe_search": [k for k, on in search.items() if on and k != "enabled"] if search["enabled"] else [],
            "upstream": {"name": known[0] if known else ", ".join(upstream), "blocks": known and known[1]}}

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
                if not self.study_rule():
                    problems["rule"] = ("Study mode is not blocking anything: "
                                        "AdGuard does not have the study list")
            except UserError as exc:
                problems["adguard"] = f"{exc}. The last modes stay in place."
            age = now - self.state["hosts_at"]
            if not self.state["hosts_at"]:
                problems["router"] = "The router has not sent its device list yet"
            elif age > LIST_LATE_SECONDS:
                problems["router"] = (f"The router last sent its device list {int(age // 60)} minutes "
                                      "ago. A device that changes address counts as not set up.")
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
                if mode not in MODES or then not in (None, *MODES):
                    raise UserError("unknown mode")
                until = None
                if item.get("minutes") is not None:
                    until = time.time() + 60 * float(item["minutes"])
                elif item.get("until") is not None:
                    until = float(item["until"])
                if until is not None and not time.time() < until < time.time() + 7 * 86400:
                    raise UserError("The end time must be within the next 7 days")
                if until is not None and then is None:
                    then = device["mode"] if device["mode"] != mode else DEFAULT
                device.update(mode=mode, until=until and int(until), then=until and then,
                              since=int(time.time()))

    def set_schedule(self, data: dict) -> None:
        """Set a device's own schedule, or the shared one. It acts from its next
        change on."""
        changes = data["changes"]
        times = [c["at"] for c in changes]
        if (len(set(times)) != len(times) or any(type(t) is not int or not 0 <= t < 1440 for t in times)
                or any(c["mode"] not in (None, *MODES) for c in changes)):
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
            if name.casefold() in taken | {OTHERS_NAME.casefold(), PROBE_NAME.casefold()}:
                raise UserError(f"There is already a device called {name}")
            if device:
                device["name"] = name
            elif mac in self.state["hosts"]:
                mode = data.get("mode", DEFAULT)
                if mode not in MODES:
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
            self.failed_logins[ip] = [*recent, now]  # counted before the slow check
        salt = bytes.fromhex(self.config.password_hash.split(":")[0])
        if not hmac.compare_digest(hash_password(str(password), salt), self.config.password_hash):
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

    # What the pages show

    def view(self) -> dict:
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
            return {"devices": devices[:-1], "others": devices[-1], "schedules_on": self.state["schedules_on"],
                    "schedule": self.state["schedule"],
                    "clock": time.localtime().tm_hour * 60 + time.localtime().tm_min, "strangers": strangers,
                    "pairing": pairing, "problems": list(self.problems.values()),
                    "setup_host": self.config.setup_host}

    def device_view(self, ip: str) -> dict:
        """What a device may see about itself: its name, mode and timer."""
        with self.lock:
            mac = self.mac_of(ip)
            device = self.device(mac) if mac else None
            if not device:
                return {"known": False}
            return {"known": True, "name": device["name"], "mode": device["mode"],
                    "next": self.next_change(device)}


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
            name, kind = FILES[path]
            cache = "max-age=604800" if name.endswith((".woff2", ".png")) else "no-cache"
            self.send(200, (STATIC / name).read_bytes(), kind, cache=cache)
        elif path == "/api/device":
            self.reply(self.modes.device_view(self.client_address[0]))
        elif path == "/api/state":
            self.need_login()
            self.reply(self.modes.view())
        elif path == "/api/explain":
            self.need_login()
            self.reply(self.modes.explain())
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
        if self.path == "/api/logout":
            modes.log_out(self.token)
            return self.reply({"ok": True}, cookie="modes=; Path=/; Max-Age=0")
        if self.path not in actions:
            raise UserError("no such action", HTTPStatus.NOT_FOUND)
        actions[self.path]()
        return self.reply(modes.view())


def main() -> int:
    if sys.argv[1:] == ["hash-password"]:
        password = getpass.getpass("Password for the app: ")
        if len(password) < 8 or password != getpass.getpass("Again: "):
            print("The two must match and have at least 8 characters", file=sys.stderr)
            return 1
        print(f"MODES_PASSWORD_HASH={hash_password(password)}")
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    config = Config.from_env()
    Handler.modes = Modes(config, AdGuard(config))
    threading.Thread(target=Handler.modes.run_clock, daemon=True).start()
    server = ThreadingHTTPServer((config.listen, config.port), Handler)
    server.daemon_threads = True
    print(f"listening on {config.listen}:{config.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
