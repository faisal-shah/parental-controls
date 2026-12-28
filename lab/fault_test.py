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
  calls to AdGuard and each time it saves: the call never arrives, or it is carried
  out and the answer is lost, or AdGuard stays away. After the repair that follows,
  AdGuard must hold exactly what it holds when nothing breaks.
- Schedules run on a clock of its own through thousands of random days: edits,
  switches, changes by hand. After a period no device may stay on its profile.
"""

from __future__ import annotations

import contextlib
import ipaddress
import itertools
import json
import random
import sys
import tempfile
import time
from pathlib import Path

import agh

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
sys.dont_write_bytecode = True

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


def config(test: agh.TestAGH, folder: Path) -> server.Config:
    return server.Config(f"http://127.0.0.1:{test.http_port}", test.user, test.password, LAN, "x" * 8, folder / "state.json", 80,
                         profiles.FILE, folder / "none", folder / "none", folder / "none", folder / "none")


def move(modes: server.Modes, **places: str) -> None:
    """From now on the router sees these devices at these addresses."""
    names = {"ipad": IPAD, "laptop": LAPTOP, "phone": PHONE}
    modes.read_network = lambda: {names[k]: {"ips": [v], "name": k} for k, v in places.items()}
    modes.tick(full=False)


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
    if modes.protection["on"] != modes.adguard.call("status")["protection_enabled"]:
        return f"protection shown as {modes.protection}"
    return ""


def contents(modes: server.Modes) -> str:
    """All that AdGuard holds of clients, rules and its main switch, to compare."""
    clients = sorted(modes.adguard.call("clients")["clients"] or [], key=lambda c: c["name"])
    for c in clients:
        c["ids"], c["blocked_services"] = sorted(c["ids"]), sorted(c["blocked_services"] or [])
    return json.dumps([clients, modes.adguard.call("filtering/status")["user_rules"],
                       modes.adguard.call("status")["protection_enabled"]], sort_keys=True)


NOON = time.mktime((2026, 10, 20, 12, 0, 0, 0, 0, -1))
PLAN = [{"at": 720 + 60, "mode": "study"}, {"at": 720 + 120, "mode": None}]
OTHER = {"tags": [], "upstreams": [], "use_global_settings": True, "use_global_blocked_services": True}
HOSTS = {"ipad": "127.0.1.11", "laptop": "127.0.1.12", "phone": "127.0.1.13"}


def interruptions(test: agh.TestAGH, folder: Path) -> None:
    print("Something breaks between two steps")
    catalog = profiles.Profiles.load()
    clock = [NOON]
    server.time.time = lambda: clock[0]

    def later(m: server.Modes, minutes: int) -> None:
        clock[0] += 60 * minutes
        m.tick(full=False)

    timer = lambda m: m.set_modes([{"mac": LAPTOP, "mode": "adguard-off", "minutes": 30}])
    plan = lambda m: m.set_schedule({"mac": "all", "changes": PLAN})
    nothing = dict.fromkeys(library.LAYER, False)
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
        return json.loads(json.dumps([[(d["name"], d["mode"]) for d in m.entries()], m.state["schedule"], m.state["own"]]))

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
        for name in ("state.json", "history.jsonl"):
            (folder / name).unlink(missing_ok=True)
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
            for kind, restart in itertools.product(("never arrives", "answer lost", "AdGuard stays away", "cannot save"), (False, True)):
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
                else:
                    adguard.count, adguard.at, adguard.lost, adguard.away = 0, step, kind == "answer lost", "away" in kind
                refused = False
                for do in steps:
                    try:
                        do(modes)
                    except (server.UserError, OSError):
                        refused = True
                        break
                reached |= kind != "cannot save" and adguard.count >= step
                tried += 1
                modes.write, adguard.at = write, None
                # Half a minute later, or after a restart of the app.
                again = server.Modes(modes.config, adguard, catalog) if restart else modes
                again.read_network = modes.read_network
                again.tick(full=True)
                if (now := contents(again)) not in right:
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


def days(seed: int) -> None:
    """The profile that a device must have, worked out apart from the app: outside
    every period it is the one last chosen outside a period."""
    print(f"Schedules through random days (seed {seed})")
    rng = random.Random(seed)
    clock = [time.mktime((2026, 10, 20, 12, 0, 0, 0, 0, -1))]
    real, server.time.time = server.time.time, lambda: clock[0]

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
                # `outside`: last chosen outside a period. `taken`: a period has begun
                # and put the device on its profile; one that was already running when
                # the schedule was changed has not. `timer`: until when one runs.
                outside, story, taken, timer = "adguard", [], False, 0.0
                for _ in range(40):
                    changed = clock[0]
                    for _ in range(rng.choice((1, 3, 9, 24, 67))):
                        clock[0] += 600
                        modes.tick(full=False)
                    on = modes.state["schedules_on"]
                    running = modes.in_period(device)
                    if on:
                        begun = running and server.around(modes.schedule_of(device), clock[0])[0][0] > changed
                        taken = running and (taken or begun)
                    if not taken and timer <= clock[0] and device["mode"] != outside:
                        bad = f"on {device['mode']} instead of {outside} after {story[-6:]}"
                        break
                    what = rng.choice(("hand", "hand", "timer", "edit", "switch", "wait", "wait", "wait"))
                    if what == "hand":
                        mode, timer = rng.choice(("study", "adguard", "adguard-off")), 0
                        modes.set_modes([{"mac": IPAD, "mode": mode}])
                        if not (on and running and taken):
                            outside, taken = mode, False
                    elif what == "timer" and not taken and timer <= clock[0]:
                        timer = clock[0] + 60 * rng.choice((30, 120, 600))
                        mode = rng.choice([i for i in ("study", "adguard", "adguard-off") if i != outside])
                        modes.set_modes([{"mac": IPAD, "mode": mode, "minutes": (timer - clock[0]) / 60}])
                    elif what == "edit":
                        a, b = sorted(rng.sample(range(0, 1440, 30), 2))
                        changes = [{"at": a, "mode": rng.choice(("study", "adguard-off"))}, {"at": b, "mode": None}]
                        modes.set_schedule({"mac": "all", "changes": rng.choice((changes, []))})
                    elif what == "switch":
                        modes.switch_schedules(not on)
                    story.append((time.strftime("%a %H:%M", time.localtime(clock[0])), what, device["mode"], modes.state["schedule"]))
                    if modes.state["schedules_on"] and not modes.in_period(device):
                        taken = False
                    if not taken and timer <= clock[0] and device["mode"] != outside:
                        bad = f"on {device['mode']} instead of {outside} right after {story[-4:]}"
                        break
                if bad:
                    bad = f"run {run}: {bad}"
                    break
    finally:
        server.time.time = real
    check("16,000 steps: outside a period, the profile last chosen outside one", not bad, bad)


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
        real = server.time.time
        try:
            interruptions(test, Path(folder))
        finally:
            server.time.time = real
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
