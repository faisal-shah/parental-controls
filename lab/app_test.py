#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "playwright"]
# ///
"""Test the Modes app against a private AdGuard Home, on loopback only.

Addresses in 127.0.1.0/24 stand for the children's network and 127.0.0.5 for
their router. Every profile is checked by asking AdGuard for names as the device.

    ./app_test.py                 the checks
    ./app_test.py --shots DIR     also use the pages in a browser, with pictures
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import dns.message
import dns.query

import agh
from rule_forms import fake_upstream
from rules import ROOT

APP = ROOT / "app" / "server.py"
ROUTER, PASSWORD = "127.0.0.5", "correct horse battery"
IPAD = ("16:00:00:00:00:01", "127.0.1.11")
LAPTOP = ("5c:00:00:00:00:02", "127.0.1.12")
PHONE = ("5c:00:00:00:00:03", "127.0.1.13")
GAME, SCHOOL, AD = "games.example", "www.khanacademy.org", "ads.doubleclick.net"
EXPECT = {"study": ("open", "blocked", "blocked"), "kid": ("open", "open", "blocked"),
          "no-filter": ("open", "open", "open")}
# Someone else's profiles.json: other names, a site of their own, extra blocks,
# settings of its own, and one where nothing opens.
OTHER_PROFILES = {"default": "homework", "profiles": [
    {"id": "homework", "name": "Homework", "says": "One school.", "color": "#5b3fa8", "picture": "book",
     "only": ["wikipedia", {"name": "My school", "domains": ["school.example"]}]},
    {"id": "teen", "name": "<b>Teen</b>", "says": "Most things.", "color": "#7fd1c7", "picture": "kite",
     "block_sites": ["games.example"], "block_services": ["discord", "tiktok"], "safe_search": False},
    {"id": "strict", "name": "Strict", "says": "House rules and one more site.", "color": "#d9d9d9",
     "block_sites": ["wikipedia.org"]},
    {"id": "night", "name": "Night", "says": "Nothing opens.", "color": "#1d2b53", "picture": "moon", "only": []}]}
failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if detail != "" and not ok else ""), flush=True)


class App:
    """The app as a process, and a client that can call from any address."""

    def __init__(self, server: agh.TestAGH, state: Path):
        self.server, self.state, self.cookie = server, state, ""
        self.port = agh.free_port()
        self.profiles = ROOT / "profiles.json"
        self.start()

    def start(self) -> None:
        user, password = agh.base64.b64decode(self.server._auth).decode().split(":", 1)
        env = {"PATH": "/usr/bin", "PYTHONDONTWRITEBYTECODE": "1", "STATE_DIRECTORY": str(self.state),
               "ADGUARD_URL": f"http://127.0.0.1:{self.server.http_port}", "ADGUARD_USER": user,
               "ADGUARD_PASSWORD": password, "ROUTER_IP": ROUTER, "CHILDREN_NET": "127.0.1.0/24",
               "MODES_PASSWORD": PASSWORD, "PROFILES": str(self.profiles),
               "RUNTIME_DIRECTORY": str(self.state), "MODES_UPDATE_STATUS": str(self.state / "status.json"), "MODES_PORT": str(self.port)}
        self.proc = subprocess.Popen(["setpriv", "--pdeathsig", "TERM", "/usr/bin/python3", str(APP)],
                                     env=env | {"MODES_LISTEN": "127.0.0.1"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            time.sleep(0.05)
        raise RuntimeError("the app did not start")

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)

    def call(self, path: str, body: object = None, source: str = "127.0.0.9",
             headers: dict | None = None, chunked: bool = False) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15, source_address=(source, 0))
        send = {"Content-Type": "application/json", "Cookie": self.cookie} | (headers or {})
        data = None if body is None else json.dumps(body).encode()
        conn.request("GET" if body is None else "POST", path, iter([data]) if chunked else data,
                     send, encode_chunked=chunked)
        reply = conn.getresponse()
        data = reply.read()
        if found := re.match(r"(modes=[^;]+)", reply.getheader("Set-Cookie") or ""):
            self.cookie = found[1]
        conn.close()
        return reply.status, json.loads(data) if data[:1] == b"{" else {"page": data.decode(errors="replace")}

    def hosts(self, *devices: tuple[str, str, str]) -> int:
        """Send the router's list, in the form luci-rpc getHostHints gives."""
        hints = {mac.upper(): {"ipaddrs": [ip], "ip6addrs": [], "name": f"{name}.lan"} for mac, ip, name in devices}
        hints["02:00:00:00:00:FE"] = {"ipaddrs": ["127.0.1.1"], "name": "router.lan"}
        return self.call("/router/devices", hints, ROUTER,
                         {"Transfer-Encoding": "chunked"}, chunked=True)[0]  # as uclient-fetch does


def answer(server: agh.TestAGH, name: str, source: str) -> str:
    reply = dns.query.udp(dns.message.make_query(name, "A"), "127.0.0.1", port=server.dns_port,
                          source=source, timeout=10)
    text = str(reply.answer)
    return "blocked" if "0.0.0.0" in text else "safe" if "forcesafesearch" in text else "open"


def expect(server: agh.TestAGH, who: str, ip: str, mode: str) -> None:
    got = tuple(answer(server, name, ip) for name in (SCHOOL, GAME, AD))
    check(f"{who}: {mode}", got == EXPECT[mode], got)


def run(server: agh.TestAGH, app: App) -> None:
    print("Access")
    check("no state without logging in", app.call("/api/state")[0] == 401)
    check("no changes without logging in", app.call("/api/devices/put", {"mac": IPAD[0], "name": "X"})[0] == 401)
    check("wrong password refused", app.call("/api/login", {"password": "wrong"})[0] == 401)
    check("a form post from another site is refused",
          app.call("/api/login", {"password": PASSWORD}, headers={"Content-Type": "text/plain"})[0] == 415)
    check("right password accepted", app.call("/api/login", {"password": PASSWORD})[0] == 200)
    check("a huge request is refused", app.call("/api/login", {"password": "x" * 600_000})[0] == 413)
    check("only the router may send the device list", app.call("/router/devices", {}, "127.0.1.11")[0] == 403)
    check("files outside static/ are not served", app.call("/../server.py")[0] == 404)
    for _ in range(8):
        app.call("/api/login", {"password": "guess"}, "127.0.1.99")
    check("guessing is stopped", app.call("/api/login", {"password": PASSWORD}, "127.0.1.99")[0] == 429)

    print("Before anything is set up")
    check("the router's list is taken", app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel")) == 200)
    until = time.monotonic() + 5  # AdGuard loads new rules in the background
    while answer(server, GAME, IPAD[1]) == "open" and time.monotonic() < until:
        time.sleep(0.1)
    state = app.call("/api/state")[1]
    check("the three devices are listed, the router is not", len(state["strangers"]) == 3, state["strangers"])
    expect(server, "an unknown device", IPAD[1], "study")

    print("Pairing with a code")
    state = app.call("/api/pairing/start", {})[1]
    code = state["pairing"]["code"]
    wrong = f"{(int(code) + 1) % 10**6:06}"
    check("a wrong code is refused", app.call("/api/claim", {"code": wrong}, IPAD[1])[0] == 400)
    check("a device outside the children's network is refused", app.call("/api/claim", {"code": code})[0] == 400)
    check("the right code is taken", app.call("/api/claim", {"code": f"{code[:3]} {code[3:]}"}, IPAD[1])[0] == 200)
    pairing = app.call("/api/state")[1]["pairing"]
    check("the parent's page sees which device it is", (pairing["mac"], pairing["host_name"]) == (IPAD[0], "iPad"), pairing)
    status, state = app.call("/api/devices/put", {"mac": IPAD[0], "name": "Blue iPad"})
    check("the device is added", status == 200 and state["devices"][0]["name"] == "Blue iPad", state)
    app.call("/api/devices/put", {"mac": LAPTOP[0], "name": "Laptop", "mode": "kid"})
    expect(server, "a device set up to start on kid", LAPTOP[1], "kid")
    check("the device's own page shows its mode",
          app.call("/api/device", source=IPAD[1])[1] == {"known": True, "name": "Blue iPad", "next": None, "profile": {
              "id": "study", "name": "Study", "says": "A short list of sites, and nothing else.",
              "color": "#17594a", "picture": "/pictures/book.svg"}})
    page = app.call("/", headers={"Host": "setup.home.arpa"})[1]["page"]
    check("setup.home.arpa opens the setup page", "Set up this device" in page)
    check("and AdGuard sends an unknown device there", "127.0.0.1" in str(dns.query.udp(
        dns.message.make_query("setup.home.arpa", "A"), "127.0.0.1", port=server.dns_port, source=PHONE[1]).answer))

    ipad, laptop = IPAD[0], LAPTOP[0]
    print("Switching")
    for a, b in (("study", "no-filter"), ("kid", "study"), ("no-filter", "kid")):
        started = time.monotonic()
        app.call("/api/modes", {"changes": [{"mac": ipad, "mode": a}, {"mac": laptop, "mode": b}]})
        spent = time.monotonic() - started
        expect(server, f"the iPad ({spent * 1000:.0f} ms)", IPAD[1], a)
        expect(server, "the laptop", LAPTOP[1], b)
    expect(server, "the phone nobody set up", PHONE[1], "study")
    check("an unknown profile is refused", app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "party"}]})[0] == 400)

    print("Timers")
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "study"}]})
    state = app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "no-filter", "until": time.time() + 3}]})[1]
    check("a timer goes back to the mode before", state["devices"][0]["then"] == "study", state["devices"][0])
    expect(server, "the iPad during the timer", IPAD[1], "no-filter")
    time.sleep(5)
    expect(server, "the iPad after the timer", IPAD[1], "study")
    check("a time in the past is refused",
          app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "no-filter", "until": 5}]})[0] == 400)

    print("Schedules")
    others = "others"

    def mode_all(mode: str, *macs: str) -> None:
        app.call("/api/modes", {"changes": [{"mac": m, "mode": mode} for m in macs]})

    mode_all("kid", ipad, laptop)
    if time.localtime().tm_sec > 50:  # leave time to set up before the minute
        time.sleep(12)
    soon = (time.localtime().tm_hour * 60 + time.localtime().tm_min + 1) % 1440
    later, before = (soon + 600) % 1440, (soon - 60) % 1440

    def plan(mac: str, *changes: tuple[int, str | None], follows: bool = True) -> tuple[int, dict]:
        return app.call("/api/schedule", {"mac": mac, "follows": follows,
                                          "changes": [{"at": at, "mode": mode} for at, mode in changes]})

    # Everyone goes off for ten hours; the laptop has a period of its own around that time.
    app.call("/api/devices/put", {"mac": PHONE[0], "name": "Phone", "mode": "study"})
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "kid", "minutes": 300, "then": "study"}]})
    plan("all", (soon, "no-filter"), (later, None))
    plan(laptop, (before, "kid"), ((soon + 5) % 1440, None))
    plan(PHONE[0], follows=False)
    status, state = plan(others, (soon, "no-filter"), (later, "study"))
    check("the next change is announced",
          status == 200 and [d["next"] and d["next"]["mode"] for d in state["devices"]] == ["no-filter", "no-filter", None], state)
    expect(server, "the iPad before the time", IPAD[1], "kid")
    time.sleep(62 - time.localtime().tm_sec)
    expect(server, "the iPad after it, its timer ended", IPAD[1], "no-filter")
    expect(server, "the laptop, inside a period of its own", LAPTOP[1], "kid")
    expect(server, "the phone, which does not follow schedules", PHONE[1], "study")
    expect(server, "a device nobody set up, by its own schedule", "127.0.1.77", "no-filter")
    after = app.call("/api/state")[1]["devices"][0]["next"]
    check("after the period comes the mode from before it", after["mode"] == "study", after)
    mode_all("study", ipad, others)
    time.sleep(3)
    expect(server, "the iPad, switched by hand during the period", IPAD[1], "study")
    app.call("/api/devices/remove", {"mac": PHONE[0]})

    def restart(schedules_on: bool) -> None:
        """As if the app had been stopped since yesterday."""
        app.stop()
        file = app.state / "modes.json"
        saved = json.loads(file.read_text())
        saved["schedules_on"] = schedules_on
        saved["devices"][0]["since"] -= 86400
        file.write_text(json.dumps(saved))
        app.start()
        time.sleep(1.5)

    restart(schedules_on=False)
    expect(server, "a missed change with all schedules off", IPAD[1], "study")
    app.call("/api/schedules", {"on": True})
    time.sleep(1.5)
    expect(server, "switching schedules on changes nothing by itself", IPAD[1], "study")
    restart(schedules_on=True)
    expect(server, "a change missed while the app was stopped", IPAD[1], "no-filter")
    for bad in ([(1440, "kid")], [(5, "x")], [(5, "kid"), (5, "no-filter")]):
        if plan(ipad, *bad)[0] != 400:
            check(f"a bad schedule is refused: {bad}", False)
    check("'Everything else' cannot be removed", app.call("/api/devices/remove", {"mac": others})[0] == 400)
    for mac in ("all", ipad, laptop, others):
        plan(mac)

    print("Addresses change")
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "no-filter"}, {"mac": laptop, "mode": "study"}]})
    app.hosts((IPAD[0], "127.0.1.21", "iPad"), (*LAPTOP, "laptop"))
    expect(server, "the iPad at its new address", "127.0.1.21", "no-filter")
    expect(server, "its old address", IPAD[1], "study")
    app.hosts((IPAD[0], LAPTOP[1], "iPad"), (LAPTOP[0], "127.0.1.21", "laptop"))
    expect(server, "the two swap: the iPad", LAPTOP[1], "no-filter")
    expect(server, "the two swap: the laptop", "127.0.1.21", "study")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (PHONE[0], IPAD[1], "Pixel"))
    expect(server, "an address two devices claim", IPAD[1], "study")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))

    print("Names and removing")
    check("rename", app.call("/api/devices/put", {"mac": ipad, "name": "Red iPad"})[0] == 200)
    expect(server, "the iPad after the rename", IPAD[1], "no-filter")
    check("a name twice is refused", app.call("/api/devices/put", {"mac": PHONE[0], "name": "red ipad"})[0] == 400)
    app.call("/api/modes", {"changes": [{"mac": laptop, "mode": "no-filter"}]})
    app.call("/api/devices/remove", {"mac": laptop})
    expect(server, "the laptop, removed", LAPTOP[1], "study")
    server.api("clients/add", {"name": "Printer", "ids": ["10.9.9.9"], "tags": [], "upstreams": []})
    check("a name AdGuard already uses is refused",
          app.call("/api/devices/put", {"mac": PHONE[0], "name": "Printer"})[0] == 400)
    check("and nothing is left behind", len(app.call("/api/state")[1]["devices"]) == 1)

    print("What the profiles do")
    says = app.call("/api/explain")[1]
    study, kid, free = says["profiles"]
    check("study shows the list's services", [s["name"] for s in study["only"]][:2] == ["Khan Academy", "IEW"], study)
    shown = {d for s in study["only"] for d in s["domains"]}
    check("each listed address opens in study", not [d for d in shown if answer(server, d, LAPTOP[1]) == "blocked"],
          [d for d in shown if answer(server, d, LAPTOP[1]) == "blocked"])
    check("blocked services, lists and safe search come from AdGuard",
          (says["services"], says["lists"][0]["name"], kid["adult"], "youtube" in kid["safe_search"], says["own_rules"])
          == (["Reddit"], "AdGuard DNS filter", True, True, 0), says)
    check("no filter shows nothing blocked", not any(free[k] for k in ("lists", "services", "adult", "malware", "safe_search")), free)
    server.api("blocked_services/update", {"ids": ["reddit", "tiktok"], "schedule": {"time_zone": "UTC"}}, "PUT")
    check("a change in AdGuard shows", app.call("/api/explain")[1]["services"] == ["Reddit", "TikTok"])

    print("Restarts and failures")
    app.stop()
    expect(server, "the iPad with the app stopped", IPAD[1], "no-filter")
    app.start()
    status, state = app.call("/api/state")
    check("still logged in, devices remembered", status == 200 and len(state["devices"]) == 1, state)
    server.api("clients/delete", {"name": "Red iPad"})
    app.hosts((*IPAD, "iPad2"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    expect(server, "a client deleted in AdGuard comes back", IPAD[1], "no-filter")
    time.sleep(2)
    check("no problems reported", app.call("/api/state")[1]["problems"] == [], app.call("/api/state")[1]["problems"])
    rules = server.api("filtering/status")["user_rules"]
    server.api("filtering/set_rules", {"rules": ["||mine.example^", *rules[:2], "", "@@||mine2.example^"]})
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    expect(server, "rules spoilt in AdGuard's page come back", LAPTOP[1], "study")
    now = server.api("filtering/status")["user_rules"]
    check("and a person's own rules stay", sorted(now) == sorted([*rules, "||mine.example^", "", "@@||mine2.example^"]), now)
    server.api("protection", {"enabled": False})
    app.stop()
    app.start()
    time.sleep(1.5)
    check("AdGuard's protection switched off is reported",
          app.call("/api/state")[1]["problems"] == ["AdGuard's protection is switched off, so it blocks nothing"])
    server.api("protection", {"enabled": True})
    names = {c["name"] for c in server.api("clients")["clients"]}
    app.call("/api/devices/remove", {"mac": ipad})
    left = {c["name"] for c in server.api("clients")["clients"]}
    check("removing a device removes only its client", names - left == {"Red iPad"} and "Printer" in left, left)


def version(number: int, says: str) -> dict:
    return {"hash": f"{number:040x}", "number": number, "says": says, "at": 1798000000 + number * 40000}


def updates(app: App) -> dict:
    """The app's side of updating. lab/install_test.py tests the updater itself."""
    print("Updates")
    check("an app without the updater says so", app.call("/api/updates")[1] == {"updates": None}
          and app.call("/api/updates", {"do": "check"})[0] == 400)
    status = {"auto": True, "installed": version(57, "fix(app): keep the chosen time when a period moves"),
              "newer": [version(59, "feat(profiles): open the school's new site"), version(58, "docs: explain site lists")],
              "earlier": [version(n, f"feat: earlier change {n}") for n in (56, 55, 54)], "checked": int(time.time()) - 600,
              "doing": None, "failed": None, "web": "https://github.com/example/parental-controls", "problem": None,
              "result": {"ok": False, "text": "Version 58 did not start. The app is back on version 57.", "at": 1,
                         "log": "profiles.json: profile \"study\": there is no site list \"khanacadmy\" in sites/"}}
    (app.state / "status.json").write_text(json.dumps(status))
    check("needs a login", app.call("/api/updates", headers={"Cookie": ""})[0] == 401)
    check("the main page's data has the version", app.call("/api/state")[1]["installed"]["newer"] == 2)
    check("an unknown request is refused", app.call("/api/updates", {"do": "rm"})[0] == 400)
    check("a request is written for the updater", app.call("/api/updates", {"do": "to", "hash": "x", "more": 1})[1]["updates"]["busy"]
          and json.loads((app.state / "request").read_text()) == {"do": "to", "hash": "x"})
    check("one at a time", app.call("/api/updates", {"do": "check"})[0] == 409)
    (app.state / "request").unlink()
    return status


def update_shots(app: App, status: dict, page: object, shot: object) -> None:
    file, request = app.state / "status.json", app.state / "request"
    page.goto(f"http://127.0.0.1:{app.port}/")
    page.wait_for_selector("#about:has-text('Version 57. Update available')")
    page.locator("#about").scroll_into_view_if_needed()
    shot("phone-footer")
    page.click("#about")
    page.wait_for_selector(".now")
    shot("phone-about")
    page.locator(".rows [data-back]").last.scroll_into_view_if_needed()
    page.locator("[data-back]").first.click()
    shot("phone-about-back")
    check("going back needs a second tap", not request.exists())
    page.click(".main[data-to]")
    page.wait_for_selector(".wait")
    check("the button asks for the newest", json.loads(request.read_text())["hash"] == status["newer"][0]["hash"])
    file.write_text(json.dumps(status | {"doing": {"number": 59, "since": time.time()}}))
    request.unlink()
    page.wait_for_selector(".wait:has-text('Installing version 59')")
    shot("phone-about-busy")
    app.stop()
    file.write_text(json.dumps(status | {"installed": status["newer"][0], "newer": [], "earlier": [status["installed"], *status["earlier"]],
                                         "result": {"ok": True, "text": "Updated to version 59.", "log": "", "at": 2}}))
    page.wait_for_timeout(1500)
    app.start()
    page.wait_for_selector("#toast:has-text('Updated to version 59')", timeout=15000)
    check("the page reloads by itself after an update", page.inner_text("#about") == "Version 59")
    page.click("#about")
    page.wait_for_selector(".now")
    shot("phone-about-new")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("small-about")
    small = [b.evaluate("e => e.getBoundingClientRect().height") for b in page.locator("#sheet button:visible").all()]
    check("its buttons are at least 44 px high", min(small) >= 44, min(small))
    page.set_viewport_size({"width": 390, "height": 844})


def other_profiles(server: agh.TestAGH, app: App) -> None:
    """The app takes another profiles.json, and a device's old profile is gone."""
    print("Someone else's profiles")
    app.call("/api/devices/put", {"mac": LAPTOP[0], "name": "Old laptop", "mode": "kid"})
    use_profiles(app, OTHER_PROFILES)
    state = app.call("/api/state")[1]
    check("the app shows them", [p["id"] for p in state["profiles"]] == ["homework", "teen", "strict", "night"], state)
    check("a device whose profile is gone gets the default", {d["mode"] for d in state["devices"]} == {"homework"}, state["devices"])
    names = (SCHOOL, "school.example", "en.wikipedia.org", GAME, "discord.com", "tiktok.com", "reddit.com", AD, "www.google.com")
    mac, ip = LAPTOP
    b, o = "blocked", "open"
    for profile, want in {"homework": (b, o, o, b, b, b, b, b, b), "teen": (o, o, o, b, b, b, b, b, o),
                          "strict": (o, o, b, o, o, b, b, b, "safe"), "night": (b,) * 9}.items():
        app.call("/api/modes", {"changes": [{"mac": mac, "mode": profile}]})
        got = tuple(answer(server, name, ip) for name in names)
        check(f"the laptop: {profile}", got == want, dict(zip(names, got, strict=True)))
    check("the setup page's name works where nothing opens", answer(server, "setup.home.arpa", ip) == o)
    tags = {c["name"]: c["tags"] for c in server.api("clients")["clients"]}
    changed = json.loads(json.dumps(OTHER_PROFILES))
    changed["profiles"].insert(1, changed["profiles"].pop())  # another order
    changed["profiles"][0]["only"][1]["domains"] = ["other.example"]
    changed["profiles"][2]["block_services"] = ["nonsense"]
    use_profiles(app, changed)
    check("an edited list works after a restart",
          (answer(server, "other.example", PHONE[1]), answer(server, "school.example", PHONE[1])) == (o, b))
    check("each profile keeps its tag", tags == {c["name"]: c["tags"] for c in server.api("clients")["clients"]}, tags)
    check("a service AdGuard does not know is reported", "nonsense" in str(app.call("/api/state")[1]["problems"]))
    app.profiles.write_text('{"default": "homework", "profiles": [}')
    app.stop()
    failed = subprocess.run(["/usr/bin/python3", "-B", str(APP), "check"], check=False, env={"PROFILES": str(app.profiles)},
                            capture_output=True, text=True)
    check("a broken file is refused with its place", failed.returncode == 1 and "line 1 column" in failed.stderr, failed.stderr)
    use_profiles(app, OTHER_PROFILES)


def use_profiles(app: App, data: dict) -> None:
    app.profiles = app.state / "profiles.json"
    app.profiles.write_text(json.dumps(data))
    if app.proc.poll() is None:
        app.stop()
    app.start()
    time.sleep(1.5)


def other_shots(app: App, folder: Path) -> None:
    from playwright.sync_api import sync_playwright

    from harness import CHROME_DIR
    print("The same pages with those profiles")
    for mac, mode in ((LAPTOP[0], "teen"), (PHONE[0], "night"), (IPAD[0], "strict")):
        app.call("/api/devices/put", {"mac": mac, "name": f"Device {mac[-1]}"})
        app.call("/api/modes", {"changes": [{"mac": mac, "mode": mode}]})
    app.call("/api/schedule", {"mac": "all", "changes": [{"at": 420, "mode": "teen"}, {"at": 900, "mode": "homework"},
                                                         {"at": 1260, "mode": "night"}]})
    errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROME_DIR / "chrome"))
        context = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        name, value = app.cookie.split("=", 1)
        context.add_cookies([{"name": name, "value": value, "url": f"http://127.0.0.1:{app.port}"}])
        page = context.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"http://127.0.0.1:{app.port}/")
        page.wait_for_selector(".device")
        page.screenshot(path=folder / "other-home.png", full_page=True)
        check("a name with HTML in it is shown as text", "<b>Teen</b>" in page.inner_text("#all"))
        page.click(".device[data-mode=teen] .day")
        page.click("#more")
        page.wait_for_timeout(300)
        page.screenshot(path=folder / "other-plan.png")
        page.click("[data-close]")
        page.click("#explain")
        page.wait_for_selector(".modes")
        for see in ("teen", "night"):
            page.click(f"#see-{see}")
            page.wait_for_timeout(300)
            page.screenshot(path=folder / f"other-{see}.png")
        page.set_viewport_size({"width": 1280, "height": 860})
        page.screenshot(path=folder / "other-computer.png")
        page.click("[data-close]")
        page.set_viewport_size({"width": 320, "height": 640})
        check("no sideways scroll at 320 px", not page.evaluate("document.documentElement.scrollWidth > innerWidth"))
        page.screenshot(path=folder / "other-small.png")
        browser.close()
    check("no script errors", not errors, errors)


def shots(app: App, folder: Path, status: dict) -> None:
    from playwright.sync_api import sync_playwright

    from harness import CHROME_DIR

    folder.mkdir(parents=True, exist_ok=True)
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel-9"), ("5c:00:00:00:00:04", "127.0.1.14", "Chromebook"))
    print("Pages in a browser")
    errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROME_DIR / "chrome"))
        phone = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2,
                                    has_touch=True, is_mobile=True)
        page = phone.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: m.type == "error" and "401" not in m.text
                and "CONNECTION_REFUSED" not in m.text and errors.append(m.text))

        def shot(name: str) -> None:
            page.wait_for_timeout(400)
            wide = page.evaluate("document.documentElement.scrollWidth > innerWidth")
            check(f"{name}: no sideways scroll", not wide)
            page.screenshot(path=folder / f"{name}.png")

        page.goto(f"http://127.0.0.1:{app.port}/")
        page.wait_for_selector("#login:not([hidden])")
        shot("phone-login")
        page.fill("#password", PASSWORD)
        page.click("#login button")
        page.wait_for_selector(".empty")
        shot("phone-empty")
        page.click("[data-add]")
        page.wait_for_selector(".code")
        shot("phone-code")
        code = re.sub(r"\D", "", page.inner_text(".code"))
        app.call("/api/claim", {"code": code}, IPAD[1])
        page.wait_for_selector("#device", timeout=20000)
        page.fill("#device-name", "Blue iPad")
        shot("phone-set-up")
        page.click("#device .main")
        page.wait_for_selector(".device")
        for name, new, mode in (("laptop", "Family laptop", "kid"), ("Pixel-9", "Pixel", "no-filter")):
            page.locator("#strangers li", has_text=name).get_by_role("button").click()
            page.fill("#device-name", new)
            page.click(f"[data-start={mode}]")
            page.click("#device .main")
            page.wait_for_selector(f".device[data-mode={mode}]:has-text('{new}')")
        page.click("#plan-all")
        shot("phone-plan-empty")
        page.click("#more")
        shot("phone-plan")
        check("a first period is a night", page.inner_text(".zone-edit small") == "10:00 PM to 7:00 AM, overnight",
              page.inner_text(".zone-edit small"))
        track, grip = page.locator(".track").bounding_box(), page.locator("[data-end=from]").bounding_box()
        page.mouse.move(grip["x"] + 22, grip["y"] + 22)
        page.mouse.down()
        page.mouse.move(track["x"] + track["width"] * 21 / 24, grip["y"] + 22, steps=8)
        page.mouse.up()
        check("dragging the start to 9 PM", page.inner_text("#from") == "9:00 PM", page.inner_text("#from"))
        page.click("#save-plan")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        page.click(".device[data-mode=kid] .day")
        page.click("#more")
        page.click("#from")
        for key in ("hour='3'", "half='720'"):
            page.click(f"[data-{key}]")
        shot("phone-time")
        page.click("#to")
        for key in ("hour='9'", "half='720'", "hour='3'", "minute='45'"):  # over the night and back
            page.click(f"[data-{key}]")
        page.click("#to")
        check("a short period", page.inner_text(".zone-edit small") == "3:00 PM to 3:45 PM", page.inner_text(".zone-edit small"))
        page.mouse.click(track["x"] + track["width"] * .4, page.locator(".track").bounding_box()["y"] + 20)
        shot("phone-plan-blank")
        page.mouse.click(track["x"] + track["width"] * (15.4 / 24) + 12, page.locator(".track").bounding_box()["y"] + 20)
        check("a tap close to a short period picks it", page.inner_text(".zone-edit small") == "3:00 PM to 3:45 PM")
        shot("phone-plan-short")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("computer-plan")
        page.set_viewport_size({"width": 390, "height": 844})
        page.click("#save-plan")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        day = next(d for d in app.call("/api/state")[1]["devices"] if d["mode"] == "kid")["day"]
        check("the device's day joins both schedules", day == [
            {"at": 420, "mode": None}, {"at": 900, "mode": "study"}, {"at": 945, "mode": None}, {"at": 1260, "mode": "study"}], day)
        page.click(".device[data-mode=no-filter] .when")
        page.click("[data-m='60']")
        shot("phone-timer")
        page.click("#start")
        page.wait_for_selector(".device[data-mode=no-filter] .when:has-text('Until')")
        page.evaluate("document.getElementById('toast').innerHTML = ''; scrollTo(0, 0)")
        shot("phone-home")
        page.screenshot(path=folder / "phone-home-full.png", full_page=True)
        page.locator(".device .name").first.click()
        shot("phone-device")
        page.click("[data-close]")
        page.click("#explain")
        page.wait_for_selector(".modes")
        page.locator(".sites summary").first.click()
        shot("phone-study")
        page.evaluate("document.getElementById('sheet').scrollTop = 9999")
        shot("phone-study-end")
        page.click("#see-kid")
        page.evaluate("document.getElementById('sheet').scrollTop = 0")
        shot("phone-kid")
        page.click("#see-no-filter")
        shot("phone-off")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("computer-modes")
        page.set_viewport_size({"width": 390, "height": 844})
        page.click("[data-close]")
        page.click("#all-study")
        page.wait_for_selector("#toast button")
        check("all devices on study", page.locator(".device[data-mode=study]").count() == 4)
        page.click("#toast button")
        page.wait_for_selector(".device[data-mode=no-filter]")
        check("undo brings every mode back", page.locator(".device[data-mode=kid]").count() == 1
              and "Until" in page.inner_text(".device[data-mode=no-filter] .when"))
        page.emulate_media(color_scheme="dark")
        shot("phone-dark")
        page.emulate_media(color_scheme="light")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("computer-home")
        page.set_viewport_size({"width": 320, "height": 640})
        shot("small-home")
        small = [b.evaluate("e => e.getBoundingClientRect().height") for b in page.locator("#app button:visible").all()]
        check("every button is at least 44 px high", min(small) >= 44, min(small))
        page.set_viewport_size({"width": 390, "height": 844})
        update_shots(app, status, page, shot)
        page.goto(f"http://127.0.0.1:{app.port}/setup")
        page.wait_for_selector("#code")
        shot("device-setup")
        browser.close()
    check("no script errors", not errors, errors)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--shots", type=Path, metavar="DIR")
    args = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=fake_upstream, args=(sock,), daemon=True).start()
    os.environ.pop("STATE_DIRECTORY", None)
    with (agh.TestAGH(upstreams=[f"127.0.0.1:{sock.getsockname()[1]}"]) as server,
          tempfile.TemporaryDirectory(dir=agh.STATE) as state):
        app = App(server, Path(state))
        try:
            run(server, app)
            status = updates(app)
            if args.shots:
                shots(app, args.shots, status)
            other_profiles(server, app)
            if args.shots:
                other_shots(app, args.shots)
        finally:
            app.stop()
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
