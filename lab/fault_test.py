#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""What the app does when something breaks between two of its steps, and when the
clock and the parent do things in any order.

    ./fault_test.py [SEED]

It runs the app's own logic in this process, against a private AdGuard Home:

- Every action a parent, the clock or a device can cause is broken at each of its
  calls to AdGuard and to the firewall, and each time it saves: the call never arrives,
  or it is carried out and the answer is lost, or AdGuard stays away. After the repair
  that follows, both must hold exactly what they hold when nothing breaks.
- Schedules run on a clock of its own through thousands of random days: edits,
  switches, changes by hand. After a period no device may stay on its profile.
"""

from __future__ import annotations

import contextlib
import http.server
import ipaddress
import itertools
import json
import os
import random
import re
import sys
import tempfile
import threading
import time
from pathlib import Path

import agh

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
sys.dont_write_bytecode = True

import internet
import library
import profiles
import server

LAN = ipaddress.IPv4Interface("127.0.1.1/24")
IPAD, LAPTOP, PHONE = "16:00:00:00:00:01", "5c:00:00:00:00:02", "5c:00:00:00:00:03"
WRITES = ("clients/add", "clients/update", "clients/delete", "filtering/set_rules", "protection")
failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


class Broken(server.AdGuard):
    """AdGuard, one of whose calls goes wrong."""
    at, lost, away, count = None, False, False, 0
    kept = ""

    def log_in(self) -> None:  # once for all: it takes seconds
        if not Broken.kept:
            super().log_in()
            Broken.kept = self.session
        self.session = Broken.kept

    def call(self, path: str, body: dict | None = None):
        self.count += 1
        if self.at is None or self.count < self.at or (self.count > self.at and not self.away):
            return super().call(path, body)
        if self.lost and path in WRITES:
            super().call(path, body)
        raise server.UserError("AdGuard is not answering")


class Kernel:
    """The firewall of a router, which keeps its table when the app stops. One of its calls goes wrong."""
    table = ""
    at, lost, count = None, False, 0

    @classmethod
    def run(cls, _: internet.Firewall, *args: str, given: str | None = None) -> str:
        if given is None:
            return json.dumps({"nftables": [{"set": {"name": n, "elem": cls.macs(n)}} for n in ("off", "known")]})
        cls.count += 1
        if cls.count == cls.at and not cls.lost:
            raise internet.FirewallError("Error: Could not process rule: Operation not permitted")
        cls.table = given
        if cls.count == cls.at:
            raise internet.FirewallError("Command timed out after 10 seconds")
        return ""

    @classmethod
    def macs(cls, name: str) -> list[str]:
        return re.search(rf"set {name} {{ type ether_addr; (?:elements = {{ (.*?) }})?", cls.table)[1].split(", ") if f"set {name} {{ type ether_addr; elements" in cls.table else []

    @classmethod
    def holds(cls) -> list:
        """Who may not use the internet."""
        return [cls.macs("off"), cls.macs("known"), "!= @known goto refuse" in cls.table]


internet.Firewall.run = lambda firewall, *args, given=None: Kernel.run(firewall, *args, given=given)


def config(test: agh.TestAGH, folder: Path) -> server.Config:
    return server.Config(f"http://127.0.0.1:{test.http_port}", test.user, test.password, LAN, folder / "none", folder / "state.json", 80,
                         profiles.FILE, folder / "none", folder / "none", folder / "none", folder / "none")


def move(modes: server.Modes, **places: str) -> None:
    """From now on the router sees these devices at these addresses."""
    names = {"ipad": IPAD, "laptop": LAPTOP, "phone": PHONE}
    modes.read_network = lambda: {names[k]: {"ips": [v], "name": k} for k, v in places.items()}
    modes.tick(full=False)


def firewall_differs(modes: server.Modes) -> str:
    """What the firewall does other than the state says."""
    off = [d["mac"] for d in modes.state["devices"] if d["internet"]["mode"] == "off"]
    shut = modes.state["others"]["internet"]["mode"] == "off"
    if Kernel.holds() != [sorted(off), sorted(d["mac"] for d in modes.state["devices"]) if shut else [], shut]:
        return f"the firewall has {Kernel.holds()} for {off}, everything else {'off' if shut else 'on'}"
    return ""


def shown_and_there(modes: server.Modes, foreign: set[str]) -> str:
    """Empty if AdGuard holds what the page shows. Asks AdGuard itself."""
    clients = {c["name"]: c for c in modes.adguard.call("clients")["clients"] or [] if c["name"] not in foreign}
    entries = {d["name"]: d for d in modes.entries()}
    if clients.keys() != entries.keys():
        return f"clients {sorted(clients)} for devices {sorted(entries)}"
    now = modes.addresses()
    for name, entry in entries.items():
        p, client = modes.profiles[entry["mode"]], clients[name]
        ids = {str(modes.config.lan.network)} if entry["mac"] == server.OTHERS else {entry["mac"], *now.get(entry["mac"], [])}
        tags = [modes.state["tags"][p.id]] if p.has_rules else []
        if set(client["ids"]) != ids or (client["tags"] or []) != tags or client["filtering_enabled"] != p.filtering:
            return f"{name}: {client['ids']} {client['tags']} instead of {sorted(ids)} {tags}"
    if foreign - {c["name"] for c in modes.adguard.call("clients")["clients"] or []}:
        return "a hand-made client is gone"
    rules = modes.adguard.call("filtering/status")["user_rules"]
    if rules.count(server.RULES_START) != 1 or "||mine.example^" not in rules:
        return f"rules {rules[:4]}"
    if wrong := firewall_differs(modes):
        return wrong
    if modes.protection["on"] != modes.adguard.call("status")["protection_enabled"]:
        return f"protection shown as {modes.protection}"
    return ""


def contents(modes: server.Modes) -> str:
    """All that AdGuard holds of clients, rules and its main switch, and whom the firewall stops, to compare."""
    clients = sorted(modes.adguard.call("clients")["clients"] or [], key=lambda c: c["name"])
    for c in clients:
        c["ids"], c["blocked_services"] = sorted(c["ids"]), sorted(c["blocked_services"] or [])
    return json.dumps([clients, modes.adguard.call("filtering/status")["user_rules"],
                       modes.adguard.call("status")["protection_enabled"], Kernel.holds()], sort_keys=True)


NOON = time.mktime((2026, 10, 20, 12, 0, 0, 0, 0, -1))
PLAN = [{"at": 720 + 60, "mode": "study"}, {"at": 720 + 120, "mode": None}]
OTHER = {"tags": [], "upstreams": [], "use_global_settings": True, "use_global_blocked_services": True}
HOSTS = {"ipad": "127.0.1.11", "laptop": "127.0.1.12", "phone": "127.0.1.13"}


def interruptions(test: agh.TestAGH, folder: Path) -> None:
    print("Something breaks between two steps")
    catalog = profiles.Profiles.load()
    clock = [NOON]
    server.time.time = lambda: clock[0]
    passed, runs = [0], time.monotonic
    server.time.monotonic = lambda: runs() + passed[0]  # the clock that nobody can put right

    def later(m: server.Modes, minutes: int) -> None:
        clock[0] += 60 * minutes
        passed[0] += 60 * minutes
        m.tick(full=False)

    timer = lambda m: m.set_modes([{"mac": LAPTOP, "mode": "adguard-off", "minutes": 30}])
    plan = lambda m: m.set_schedule({"mac": "all", "changes": PLAN})
    offline = lambda *macs, **more: lambda m: m.set_modes([{"mac": mac, "mode": "off", **more} for mac in macs], "internet")
    night = [{"at": 720 + 60, "mode": "off"}, {"at": 720 + 120, "mode": None}]
    curfew = lambda mac="all": lambda m: m.set_schedule({"track": "internet", "mac": mac, "changes": night, "follows": True})
    nothing = dict.fromkeys(profiles.FOLLOWS, False)
    service = lambda *domains, key=None: lambda m: m.put_service({"kind": "allowed", "id": key, "name": "School", "domains": domains})
    profile = lambda layer, key=None: lambda m: m.put_profile({
        "id": key, "name": "Homework", "color": "#2f6fdb", "picture": None, "only": ["wikipedia", "own-1"], "blocks": [],
        "block_services": ["discord"], "layer": layer})
    follow = {"lists": True, "services": True, "adult": None, "malware": None, "safe_search": None}
    made = [service("school.example"), profile(follow)]  # own-1 and own-2
    worn = [*made, lambda m: m.set_modes([{"mac": IPAD, "mode": "own-2"}]),
            lambda m: m.set_schedule({"mac": "all", "changes": [{"at": 60, "mode": "own-2"}, {"at": 120, "mode": None}]})]
    file = {}

    def save_and_delete(m: server.Modes) -> None:
        file.update(json.loads(json.dumps(library.save_all(m.state["own"], m.state["kept"]))))
        m.remove_own({"kind": "profiles", "id": "own-2"})
        m.remove_own({"kind": "allowed", "id": "own-1"})

    # What to do first, then the steps to break, each of which stands on its own.
    actions = {
        "a device is set up": ([], [lambda m: m.put_device({"mac": PHONE, "name": "Phone", "mode": "adguard-off"})]),
        "a device is renamed": ([], [lambda m: m.put_device({"mac": IPAD, "name": "Tablet"})]),
        "two devices swap names": ([], [lambda m: m.put_device({"mac": IPAD, "name": "Spare"}), lambda m: m.put_device({"mac": LAPTOP, "name": "iPad"})]),
        "a device is removed": ([], [lambda m: m.remove_device(LAPTOP)]),
        "profiles are switched": ([], [lambda m: m.set_modes([{"mac": IPAD, "mode": "adguard-off"}, {"mac": LAPTOP, "mode": "study"},
                                                              {"mac": "others", "mode": "study"}])]),
        "a timer is set": ([], [timer]),
        "a timer ends": ([timer], [lambda m: later(m, 31)]),
        "a schedule is set": ([], [plan]),
        "a period begins": ([plan], [lambda m: later(m, 61)]),
        "a period ends": ([plan, lambda m: later(m, 61)], [lambda m: later(m, 60)]),
        "a device's own period begins": ([lambda m: m.set_schedule({"mac": LAPTOP, "changes": PLAN, "follows": True})], [lambda m: later(m, 61)]),
        "schedules are switched off": ([plan, lambda m: later(m, 61)], [lambda m: m.switch_schedules(False)]),
        "a device moves": ([], [lambda m: move(m, **HOSTS | {"ipad": "127.0.1.31"})]),
        "two devices swap addresses": ([], [lambda m: move(m, **HOSTS | {"ipad": "127.0.1.12", "laptop": "127.0.1.11"})]),
        "a device goes to sleep": ([], [lambda m: move(m, laptop="127.0.1.12")]),
        "a sleeping device's address goes to another": ([lambda m: move(m, laptop="127.0.1.12")],
                                                        [lambda m: move(m, laptop="127.0.1.12", phone="127.0.1.11")]),
        "protection is switched off": ([], [lambda m: m.set_protection(False, None)]),
        "protection is switched on": ([lambda m: m.set_protection(False, None)], [lambda m: m.set_protection(True, None)]),
        "the internet goes off": ([], [offline(IPAD, LAPTOP)]),
        "the internet goes on": ([offline(IPAD, "others")], [lambda m: m.set_modes([{"mac": IPAD, "mode": "on"}, {"mac": "others", "mode": "on"}], "internet")]),
        "it goes off for everything else": ([], [offline("others")]),
        "a timer of the internet ends": ([offline(IPAD, minutes=30)], [lambda m: later(m, 31)]),
        "an internet schedule is set": ([], [curfew()]),
        "a period without internet begins": ([curfew(), curfew("others")], [lambda m: later(m, 61)]),
        "a period without internet ends": ([curfew(), curfew("others"), lambda m: later(m, 61)], [lambda m: later(m, 60)]),
        "both schedules change at once: it begins": ([plan, curfew()], [lambda m: later(m, 61)]),
        "both schedules are switched off": ([plan, curfew(), lambda m: later(m, 61)], [lambda m: m.switch_schedules(False)]),
        "a device is set up while everything else is off": ([offline("others")], [lambda m: m.put_device({"mac": PHONE, "name": "Phone", "mode": "study"})]),
        "a device is removed while it and everything else are off": ([offline("others", LAPTOP)], [lambda m: m.remove_device(LAPTOP)]),
        "a service is made": ([], [service("school.example")]),
        "a profile is made": (made[:1], [profile(follow)]),
        "a profile in use is changed": (worn, [profile(nothing, "own-2")]),
        "a service in use is changed": (worn, [service("other.example", key="own-1")]),
        "a profile in use is deleted": (worn, [lambda m: m.remove_own({"kind": "profiles", "id": "own-2", "instead": "study"})]),
        "a service is deleted": (made[:1], [lambda m: m.remove_own({"kind": "allowed", "id": "own-1"})]),
        "a device goes to a new profile": (made, [lambda m: m.set_modes([{"mac": IPAD, "mode": "own-2"}])]),
        "a saved file is restored": ([*made, save_and_delete], [lambda m: m.restore_library({"file": file})]),
        "a device that clashes with a hand-made client": ([], [lambda m: m.put_device({"mac": PHONE, "name": "Phone", "mode": "study"})]),
    }

    def kept(m: server.Modes) -> list:
        """What must be as before when the person is told that it failed."""
        return json.loads(json.dumps([[(d["name"], d["mode"], d["internet"]["mode"]) for d in m.entries()], m.state["schedule"], m.state["internet_schedule"], m.state["own"]]))

    def noted(m: server.Modes) -> list:
        """The history, but for what AdGuard is set to: that may change although no answer comes."""
        return [e for e in m.history.entries if e["about"] != ["AdGuard"]]

    def start(what: str, first: list) -> tuple[server.Modes, Broken, set[str]]:
        clock[0], number = NOON, itertools.count(1)
        library.new_id = lambda: f"own-{next(number)}"
        for c in test.api("clients")["clients"] or []:
            test.api("clients/delete", {"name": c["name"]})
        test.api("filtering/set_rules", {"rules": ["||mine.example^"]})
        test.api("protection", {"enabled": True})
        foreign = {"Old"} if "clashes" in what else set()
        for name in foreign:
            test.api("clients/add", OTHER | {"name": name, "ids": [PHONE, "02:aa:aa:aa:aa:aa"]})
        for name in ("state.json", "state.old", "history.jsonl"):
            (folder / name).unlink(missing_ok=True)
        Kernel.table = ""
        adguard = Broken(config(test, folder))
        modes = server.Modes(config(test, folder), adguard, catalog)
        move(modes, **HOSTS)
        modes.put_device({"mac": IPAD, "name": "iPad", "mode": "study"})
        modes.put_device({"mac": LAPTOP, "name": "Laptop", "mode": "adguard"})
        for do in first:
            do(modes)
        modes.tick(full=True)
        return modes, adguard, foreign

    for what, (first, steps) in actions.items():
        modes, adguard, foreign = start(what, first)
        right, moves = [contents(modes)], "moves" in what or "address" in what or "sleep" in what or "begins" in what or "ends" in what
        for do in steps:
            with contextlib.suppress(server.UserError):
                do(modes)
            modes.tick(full=True)
            right.append(contents(modes))
        if moves:  # these happen, whatever breaks
            right = right[-1:]
        bad, step, tried = "", 0, 0
        reached = True
        while reached and not bad:
            step += 1
            reached = False
            for kind, restart in itertools.product(("never arrives", "answer lost", "AdGuard stays away", "cannot save", "the firewall refuses", "the firewall's answer lost"), (False, True)):
                modes, adguard, foreign = start(what, first)
                before, told = kept(modes), noted(modes)
                saves, write = 0, modes.write

                def failing_write(state: dict, at: int = step, write: object = write) -> None:
                    nonlocal saves, reached
                    saves += 1
                    if saves == at:
                        reached = True
                        raise OSError(28, "No space left on device")
                    write(state)

                if kind == "cannot save":
                    modes.write = failing_write
                elif "firewall" in kind:
                    Kernel.count, Kernel.at, Kernel.lost = 0, step, "lost" in kind
                else:
                    adguard.count, adguard.at, adguard.lost, adguard.away = 0, step, kind == "answer lost", "away" in kind
                refused = False
                for do in steps:
                    try:
                        do(modes)
                    except (server.UserError, OSError):
                        refused = True
                        break
                reached |= Kernel.count >= step if "firewall" in kind else kind != "cannot save" and adguard.count >= step
                tried += 1
                Kernel.at = None
                modes.write, adguard.at = write, None
                if refused and not restart and "firewall" not in kind:  # it works, so there is nothing to wait for
                    bad = firewall_differs(modes)
                # Half a minute later, or after a restart of the app.
                again = server.Modes(modes.config, adguard, catalog) if restart else modes
                again.read_network = modes.read_network
                again.tick(full=True)
                if bad:
                    bad = f"right after it was refused, {bad}"
                elif (now := contents(again)) not in right:
                    bad = f"AdGuard holds {now[:600]} instead of {right[-1][:600]}"
                elif not (bad := shown_and_there(again, foreign)) and refused and len(steps) == 1 and not moves \
                        and kept(again) != before:
                    bad = f"refused, but {kept(again)}"
                elif refused and len(steps) == 1 and not moves and noted(again) != told:
                    bad = f"refused, but the history has {noted(again)[-2:]}"
                if bad:
                    bad = f"step {step}, {kind}{', then a restart' * restart}: {bad}"
                    break
        check(f"{what} ({tried} ways to break it)", not bad, bad)

    print("The internet and AdGuard do not wait for each other")
    modes, adguard, _ = start("", [])
    adguard.count, adguard.at, adguard.away = 0, 1, True
    offline(IPAD)(modes)
    check("with AdGuard away, a device's internet goes off", Kernel.holds()[0] == [IPAD])
    curfew(LAPTOP)(modes)
    later(modes, 61)
    check("and by schedule", Kernel.holds()[0] == [IPAD, LAPTOP], Kernel.holds())
    adguard.at = None

    call, slow = adguard.call, .3

    def slowly(path: str, body: dict | None = None):
        if body is None and adguard.gives_way():
            raise server.GivesWay
        time.sleep(slow)
        return call(path, body)

    adguard.call = slowly
    for what, busy in {"while the clock looks at AdGuard": lambda: modes.tick(full=True), "while the page of profiles is read": modes.show_library,
                       "while a profile waits for AdGuard": modes.ask_first}.items():
        thread = threading.Thread(target=busy)
        thread.start()
        time.sleep(1.5 * slow)  # past the question whether AdGuard is there
        began = time.perf_counter()
        modes.set_modes([{"mac": IPAD, "mode": "on"}], "internet")
        modes.set_modes([{"mac": IPAD, "mode": "off"}], "internet")
        took = time.perf_counter() - began
        thread.join()
        check(f"{what}, the internet is switched at once", took < 2.5 * slow, f"{took:.1f} s")
    check("the clock then looks again", modes.again)
    modes.waiting.add(always := object())
    modes.tick(full=True)
    modes.waiting.discard(always)
    check("and gives way only once, whoever waits", not modes.again)
    modes.set_modes([{"mac": LAPTOP, "mode": "adguard-off", "minutes": 30}])
    clock[0] += 31 * 60
    passed[0] += 31 * 60
    slow = 1.0  # and a timer ends just then
    thread = threading.Thread(target=modes.tick, args=(False,))
    thread.start()
    time.sleep(.3)
    began = time.perf_counter()
    modes.set_modes([{"mac": IPAD, "mode": "on"}], "internet")
    modes.set_modes([{"mac": IPAD, "mode": "off"}], "internet")
    took = time.perf_counter() - began
    thread.join()
    slow = 0
    check("nor when a profile's timer ends while AdGuard hangs", took < .5, f"{took:.1f} s")
    modes.tick(full=True)
    check("and that timer has ended", shown_and_there(modes, set()) == "" and modes.device(LAPTOP)["mode"] != "adguard-off", modes.device(LAPTOP))
    del adguard.call
    modes.next_online = 0
    modes.set_schedule({"track": "internet", "mac": IPAD, "changes": [], "follows": True})
    check("it is known when the internet changes next", clock[0] < modes.next_online < clock[0] + 86400, modes.next_online - clock[0])
    adguard.count, adguard.at, adguard.away = 0, 1, True
    modes.switch_schedules(False)
    check("with AdGuard away, schedules can be switched off", not modes.state["schedules_on"])
    modes.switch_schedules(True)
    adguard.at = None
    Kernel.table = ""  # as if someone had taken the table out
    with contextlib.suppress(internet.FirewallError):
        modes.firewall.tend()
    check("a table that is gone comes back", Kernel.holds()[0] == [IPAD, LAPTOP], Kernel.holds())
    modes.firewall.run = lambda *_, **__: (_ for _ in ()).throw(internet.FirewallError("Operation not permitted"))
    modes.set_modes([{"mac": IPAD, "mode": "adguard-off"}])
    check("with the firewall away, a profile can be switched", "adguard-off" in shown_and_there(modes, set()) or modes.device(IPAD)["mode"] == "adguard-off")
    modes.firewall.loaded = None
    modes.tick(full=True)
    check("and it is said that the firewall does nothing", "Operation not permitted" in modes.problems.get("internet", ""), modes.problems)
    del modes.firewall.run
    modes.tick(full=True)
    check("until it does", "internet" not in modes.problems and Kernel.holds()[0] == [IPAD, LAPTOP], (modes.problems, Kernel.holds()))
    modes.firewall.leave()
    modes.tick(full=True)
    check("an app that ends leaves nobody without internet", "chain forward" not in Kernel.table, Kernel.table)

    print("Someone changes the app's work in AdGuard")
    # On a profile with settings of its own; the others follow AdGuard's.
    modes, _, _ = start("", [lambda m: m.set_modes([{"mac": LAPTOP, "mode": "adguard-off"}])])
    right = contents(modes)
    laptop = next(c for c in test.api("clients")["clients"] if c["name"] == "Laptop")
    check("AdGuard off has its own settings", not laptop["use_global_settings"], laptop)
    wrong = {name: not laptop[name] for name in ("safebrowsing_enabled", "parental_enabled", "filtering_enabled",
                                                 "use_global_settings", "use_global_blocked_services")}
    for name, value in (*wrong.items(), ("safe_search", laptop["safe_search"] | {"enabled": True}), ("tags", ["device_tv"]), ("ids", [LAPTOP])):
        test.api("clients/update", {"name": "Laptop", "data": laptop | {name: value}})
        spoiled = contents(modes) != right
        modes.tick(full=True)
        check(f"{name} is put right", spoiled and contents(modes) == right, (spoiled, contents(modes)[:500]))
    test.api("filtering/set_rules", {"rules": ["||mine.example^"]})
    modes.tick(full=True)
    check("the rules are put back", contents(modes) == right)
    held = [r for r in json.loads(right)[1] if "denyallow=" in r]
    check("Study's rule is among them", len(held) >= 1 and all("khanacademy.org" in r and "ctag=" in r for r in held), held)
    test.api("filtering/set_rules", {"rules": [r for r in json.loads(right)[1] if not r.startswith("!")]})
    modes.tick(full=True)
    check("also if only the lines around them are gone", contents(modes) == right, contents(modes)[:900])

    mine = ["||game.example^$ctag=user_child", "! about user_child", "@@||fine.example^"]
    test.api("filtering/set_rules", {"rules": [mine[0], *json.loads(right)[1], *mine[1:]]})
    modes.tick(full=True)
    now = test.api("filtering/status")["user_rules"]
    check("a person's own rules stay, whatever they say", [r for r in now if r in mine] == mine and len(now) == len(json.loads(right)[1]) + 3, now)
    test.api("filtering/set_rules", {"rules": json.loads(right)[1]})

    print("A file cannot be read")
    for name in ("state.json", "history.jsonl"):
        modes, _, _ = start("", [curfew(), plan])
        modes.save({})
        modes.history.add([("x", "y", "z")])
        file = modes.config.state_file.with_name(name)
        file.chmod(0)
        modes = server.Modes(modes.config, modes.adguard, catalog)
        check(f"{name}: the app starts, with the devices", len(modes.state["devices"]) == 2 and bool(modes.state["note"]) == (name == "state.json"), modes.state["note"])
        modes.history.add([("x", "after", "z")])
        modes.write(modes.state)
        check(f"{name}: and can write it again", server.Modes(modes.config, modes.adguard, catalog).history.entries[-1]["what"] == "after")
        file.chmod(0o600)

    print("The clock is years ahead for a while")
    modes, _, _ = start("", [curfew(), plan])
    clock[0] += 5 * 365 * 86400
    later(modes, 61)
    modes.set_modes([{"mac": LAPTOP, "mode": "adguard-off", "minutes": 90}])
    ahead = [(d["mode"], d["internet"]["mode"]) for d in modes.state["devices"]]
    clock[0] -= 5 * 365 * 86400
    modes.tick(full=False)
    check("periods began by it, and a timer", ahead == [("study", "off"), ("adguard-off", "off")], ahead)
    check("the timer ends when it should", abs(modes.device(LAPTOP)["until"] - clock[0] - 90 * 60) < 3, modes.device(LAPTOP)["until"] - clock[0])
    later(modes, 60)
    check("with the right time, the period ends at its end", (modes.device(IPAD)["mode"], modes.device(IPAD)["internet"]["mode"]) == ("study", "on"), modes.device(IPAD))

    modes, _, _ = start("", [curfew(), plan])
    clock[0] += 5 * 365 * 86400
    later(modes, 61)
    modes.set_modes([{"mac": LAPTOP, "mode": "adguard-off", "minutes": 90}])
    modes.state["note"] = {"text": "Something to read", "until": int(clock[0]) + 86400}
    modes.save({})
    clock[0] -= 5 * 365 * 86400 + 30 * 86400
    modes = server.Modes(modes.config, modes.adguard, catalog)
    move(modes, **HOSTS)
    modes.tick(full=False)
    clock[0] += 30 * 86400
    modes.tick(full=True)
    check("the router restarts meanwhile, with a clock that is behind, and gets the right time", abs(modes.device(LAPTOP)["until"] - clock[0] - 90 * 60) < 3
          and all(server.plan_of(d, t)["since"] <= clock[0] for d in modes.entries() for t in server.TRACKS), modes.device(LAPTOP))
    check("a message from before is still to be read", "Something to read" in modes.problems.values() or modes.state["note"]["until"] > clock[0], modes.problems)

    modes, _, _ = start("", [curfew(), plan])
    clock[0] += 400 * 86400
    later(modes, 61)
    modes.save({})
    clock[0] -= 400 * 86400
    modes = server.Modes(modes.config, modes.adguard, catalog)
    move(modes, **HOSTS)
    modes.settled = 0
    later(modes, 1)
    later(modes, 25 * 60)
    check("the clock was put right while the app did not run: after an hour the schedules act again", modes.device(IPAD)["internet"]["mode"] == "on", modes.device(IPAD))

    for off, minutes, words in ((-20 * 86400, 120, "20 days behind"), (-3600, 180, "an hour behind"), (3600, 180, "an hour ahead")):
        modes, _, _ = start("", [curfew(), plan])
        clock[0] += off
        modes = server.Modes(modes.config, modes.adguard, catalog)
        move(modes, **HOSTS)
        modes.tick(full=False)
        modes.set_modes([{"mac": LAPTOP, "mode": "off", "minutes": minutes}], "internet")
        modes.state["note"] = {"text": "Something to read", "until": int(clock[0]) + 86400}
        later(modes, 5)
        clock[0] -= off
        modes.tick(full=False)
        left = modes.device(LAPTOP)["internet"]["until"] - clock[0]
        check(f"a timer set by a clock that is {words} runs as long as it should", abs(left - 60 * (minutes - 5)) < 3, left / 60)
        check("and a message stays for a day", abs(modes.state["note"]["until"] - clock[0] - 86400) < 3600, modes.state["note"])

    modes, _, _ = start("", [curfew(), plan])
    modes.set_modes([{"mac": LAPTOP, "mode": "off", "minutes": 120}], "internet")
    until = modes.device(LAPTOP)["internet"]["until"]
    modes.save({})
    clock[0] -= 20 * 86400
    modes = server.Modes(modes.config, modes.adguard, catalog)
    move(modes, **HOSTS)
    later(modes, 1)
    clock[0] += 20 * 86400
    modes.tick(full=False)
    check("one from before the restart ends when it was to end", modes.device(LAPTOP)["internet"]["until"] == until, modes.device(LAPTOP)["internet"]["until"] - until)

    print("The power goes while the state is written")
    modes, _, _ = start("", [curfew(), plan])
    modes.save({})
    file = modes.config.state_file
    file.with_suffix(".old").write_text("{")
    file.replace(file.with_suffix(".new"))
    found, notes = server.read_state(file)
    check("between the two steps: what was written is used", bool(found) and len(found["devices"]) == 2 and not notes, notes)
    file.write_text("damaged")
    found, notes = server.read_state(file)
    check("and if the file is damaged, with a message", bool(found) and len(found["devices"]) == 2 and len(notes) == 1, notes)

    print("The night in which the clock skips an hour")
    zone = os.environ.get("TZ")
    os.environ["TZ"] = "America/Chicago"
    time.tzset()
    for night in ([(135, "off"), (180, "on")], [(105, "off"), (150, "on")]):
        at = time.mktime((2027, 3, 14, 5, 0, 0, 0, 0, -1))
        check(f"the last of two changes counts: {night}", server.around([{"at": a, "mode": m} for a, m in night], at)[0][1] == "on")
    os.environ.pop("TZ") if zone is None else os.environ.update(TZ=zone)
    time.tzset()

    print("The storage is full")
    modes, _, _ = start("", [])
    write = modes.write
    modes.write = lambda _: (_ for _ in ()).throw(OSError(28, "No space left on device"))
    offline(IPAD)(modes)
    check("the internet can be switched", Kernel.holds()[0] == [IPAD] and "No space" in modes.problems["disk"], modes.problems)
    modes.set_modes([{"mac": IPAD, "mode": "on"}], "internet")
    check("and back", Kernel.holds()[0] == [])
    offline(IPAD)(modes)
    modes.write = write
    modes.tick(full=True)
    check("with room again, it is saved", "disk" not in modes.problems and server.Modes(modes.config, modes.adguard, catalog).device(IPAD)["internet"]["mode"] == "off")
    test.query("mine.example")
    filled, usage = len(test.querylog()), server.shutil.disk_usage
    server.shutil.disk_usage = lambda _: usage(folder)._replace(free=server.ROOM - 1)
    modes.tick(full=True)
    modes.tick(full=True)
    modes.emptied -= 3601
    test.query("mine.example")
    modes.tick(full=True)
    check("not again an hour later, if that did not help", len(test.querylog()) > 0)
    test.api("querylog_clear", {})
    server.shutil.disk_usage = usage
    check("before that, AdGuard's log is emptied", filled and not test.querylog(), filled)
    check("once, and the history says so", ["storage" in e["what"] for e in modes.history.entries].count(True) == 1, modes.history.entries[-3:])


def days(seed: int) -> None:
    """The profile that a device must have, worked out apart from the app: outside
    every period it is the one last chosen outside a period."""
    print(f"Schedules through random days (seed {seed})")
    rng = random.Random(seed)
    clock = [time.mktime((2026, 10, 20, 12, 0, 0, 0, 0, -1))]
    real = server.time.time, server.time.monotonic
    server.time.time = server.time.monotonic = lambda: clock[0]

    class Nothing:
        def __getattr__(self, name: str) -> object:
            return lambda *args, **more: {}

    bad = ""
    try:
        with tempfile.TemporaryDirectory() as folder:
            nowhere = Path(folder, "none")
            conf = server.Config("", "", "", LAN, "x" * 8, Path(folder, "m.json"), 80, profiles.FILE, nowhere, nowhere, nowhere, nowhere)
            for run in range(400):
                modes = server.Modes(conf, Nothing(), profiles.Profiles.load())
                modes.sync = modes.save = lambda *_: None
                modes.adguard_problems = modes.read_network = dict
                device = server.new_entry(IPAD, "iPad", "adguard")
                modes.state["devices"] = [device]
                track = ("profile", "internet")[run % 2]
                usual, *special = ("adguard", "study", "adguard-off") if track == "profile" else ("on", "off")
                plan = server.plan_of(device, track)
                # `outside`: last chosen outside a period. `taken`: a period has begun
                # and put the device on its profile; one that was already running when
                # the schedule was changed has not. `timer`: until when one runs.
                outside, story, taken, timer = usual, [], False, 0.0
                for _ in range(40):
                    changed = clock[0]
                    for _ in range(rng.choice((1, 3, 9, 24, 67))):
                        clock[0] += 600
                        modes.tick(full=False)
                    on = modes.state["schedules_on"]
                    running = modes.in_period(device, track)
                    if on:
                        begun = running and server.around(modes.schedule_of(device, track), clock[0])[0][0] > changed
                        taken = running and (taken or begun)
                    if not taken and timer <= clock[0] and plan["mode"] != outside:
                        bad = f"on {plan['mode']} instead of {outside} after {story[-6:]}"
                        break
                    what = rng.choice(("hand", "hand", "timer", "edit", "switch", "wait", "wait", "wait"))
                    if what == "hand":
                        mode, timer = rng.choice((usual, *special)), 0
                        modes.set_modes([{"mac": IPAD, "mode": mode}], track)
                        if not (on and running and taken):
                            outside, taken = mode, False
                    elif what == "timer" and not taken and timer <= clock[0]:
                        timer = clock[0] + 60 * rng.choice((30, 120, 600))
                        mode = rng.choice([i for i in (usual, *special) if i != outside])
                        modes.set_modes([{"mac": IPAD, "mode": mode, "minutes": (timer - clock[0]) / 60}], track)
                    elif what == "edit":
                        a, b = sorted(rng.sample(range(0, 1440, 30), 2))
                        changes = [{"at": a, "mode": rng.choice(special)}, {"at": b, "mode": None}]
                        modes.set_schedule({"track": track, "mac": "all", "changes": rng.choice((changes, []))})
                    elif what == "switch":
                        modes.switch_schedules(not on)
                    story.append((time.strftime("%a %H:%M", time.localtime(clock[0])), what, plan["mode"], modes.state[server.TRACKS[track]]))
                    if modes.state["schedules_on"] and not modes.in_period(device, track):
                        taken = False
                    if not taken and timer <= clock[0] and plan["mode"] != outside:
                        bad = f"on {plan['mode']} instead of {outside} right after {story[-4:]}"
                        break
                if bad:
                    bad = f"run {run}: {bad}"
                    break
    finally:
        server.time.time, server.time.monotonic = real
    check("16,000 steps: outside a period, the profile or internet last chosen outside one", not bad, bad)


class Stranger(http.server.BaseHTTPRequestHandler):
    answer = b""

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.answer) or 100))
        self.end_headers()
        self.wfile.write(self.answer)

    def log_message(self, *args) -> None:
        pass


def login(test: agh.TestAGH, folder: Path) -> None:
    print("The app's session in AdGuard")
    adguard = server.AdGuard(config(test, folder))
    check("the first call logs in", adguard.call("status")["running"])
    adguard.session = "agh_session=" + "0" * 32
    check("an ended session is made again", adguard.call("status")["running"])
    start = time.monotonic()
    for _ in range(50):
        adguard.call("clients")
    check("the password is not checked with each call", time.monotonic() - start < 1, time.monotonic() - start)
    port = agh.free_port()
    adguard.url = f"http://127.0.0.1:{port}"
    try:
        said = adguard.call("status")
    except server.UserError as exc:
        said = str(exc)
    check("an AdGuard that does not run is said, with its address", said == f"AdGuard at {adguard.url} is not running", said)
    with http.server.HTTPServer(("127.0.0.1", port), Stranger) as stranger:
        threading.Thread(target=stranger.serve_forever, daemon=True).start()
        for answer, want in ((b"<html>Setup", "its setup is not finished"), (b"", "cannot be reached")):
            Stranger.answer = answer
            try:
                said = adguard.call("status")
            except server.UserError as exc:
                said = str(exc)
            check(f"so is {answer.decode() or 'one that ends while it answers'}", want in str(said), said)
        stranger.shutdown()
    adguard.url = f"http://127.0.0.1:{test.http_port}"
    adguard.session, adguard.login["password"] = "", "wrong"
    try:
        said = adguard.call("status")
    except server.UserError as exc:
        said = str(exc)
    check("a wrong password is said", "refused this app's login" in said, said)


def main() -> int:
    server.print = lambda *args, **more: None  # the app says each time what is broken
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else random.randrange(10**6)
    days(seed)
    with agh.TestAGH(upstreams=["127.0.0.1:9"]) as test, tempfile.TemporaryDirectory(dir=agh.STATE) as folder:
        login(test, Path(folder))
        real = server.time.time, server.time.monotonic
        try:
            interruptions(test, Path(folder))
        finally:
            server.time.time, server.time.monotonic = real
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
