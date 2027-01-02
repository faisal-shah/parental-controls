#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "opencv-python-headless", "playwright"]
# ///
"""Test Parental Controls against a private AdGuard Home, on loopback only.

Addresses in 127.0.1.0/24 stand for the router's own network and 127.0.0.5 for
the router's own lookups. Files stand for its lists of devices, scripts for ubus and nft. Every profile is checked by asking AdGuard for names as the device.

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
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import dns.message
import dns.query
import dns.rcode

import agh
from rule_forms import fake_upstream
from rules import ROOT

sys.path.insert(0, str(ROOT / "app"))
import activity
import outside
import passwords
import server as server_app
import signs

APP = ROOT / "app" / "server.py"
OUTSIDE, PASSWORD = "127.0.0.5", "271828"
IPAD = ("16:00:00:00:00:01", "127.0.1.11")
LAPTOP = ("5c:00:00:00:00:02", "127.0.1.12")
PHONE = ("5c:00:00:00:00:03", "127.0.1.13")
PORTS = {"lan1": 1, "lan2": 2, "eth5": 258, "wl0": 4}  # of the router's bridge, with the kernel's numbers
GAME, SCHOOL, AD = "games.example", "www.khanacademy.org", "ads.doubleclick.net"
EXPECT = {"study": ("open", "blocked", "blocked"), "adguard": ("open", "open", "blocked"),
          "adguard-off": ("open", "open", "open")}
# Someone else's profiles.json: other names, extra blocks, settings of its own, and one where nothing opens.
OTHER_PROFILES = {"default": "homework", "start": [], "profiles": [
    {"id": "homework", "name": "Homework", "says": "One school.", "color": "#5b3fa8", "picture": "book",
     "only": ["wikipedia", "iew"]},
    {"id": "teen", "name": "<b>Teen</b>", "says": "Most things.", "color": "#7fd1c7", "picture": "kite",
     "block_services": ["discord", "tiktok", "icloud_private_relay"], "layer": {"safe_search": False}},
    {"id": "strict", "name": "Strict", "says": "House rules and one more service.", "color": "#d9d9d9",
     "block_services": ["discord"]},
    {"id": "night", "name": "Night", "says": "Nothing opens.", "color": "#1d2b53", "picture": "moon", "only": []}]}
failures = 0
FIRST_ROUND = 4  # seconds from a start until the app has logged in to AdGuard and repaired it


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
        self.leases, self.neighbours, self.run = state / "leases", state / "arp", state / "run"
        self.neighbours.write_text("")
        self.run.mkdir()
        self.look = "0"  # not at the internet, which the lab does not have
        ubus = state / "bin/ubus"
        ubus.parent.mkdir()
        self.around()
        ubus.write_text(f'#!/bin/sh\n[ ! -e {state}/ubus-refuses ] || {{ echo "Permission denied" >&2; exit 4; }}\n'
                        f'case "$*" in *profiles.router*) exec /usr/bin/python3 -B {ROOT}/lab/fake_router.py {self.run} ;; esac\n'
                        f'echo "$@" >>{state}/ubus.log\n'
                        f'! grep -qs check {self.run}/request || rm {self.run}/request\n')
        ubus.chmod(0o755)
        self.nft, self.table = state / "bin/nft", state / "firewall/table"
        self.table.parent.mkdir()
        self.nft.write_text(f'#!/bin/sh\nexec /usr/bin/python3 -B {ROOT}/lab/fake_nft.py {self.table.parent} "$@"\n')
        self.nft.chmod(0o755)
        self.net = state / "net"
        (self.net / "br-lan/brif").mkdir(parents=True)
        for name, number in PORTS.items():
            (self.net / name / "brport").mkdir(parents=True)
            (self.net / name / "brport/port_no").write_text(f"{number:#x}\n")
            (self.net / name / "carrier").write_text("1\n")
            (self.net / "br-lan/brif" / name).symlink_to(self.net / name / "brport")
        (self.net / "wl0/phy80211").mkdir()
        self.heard()
        self.start()

    def around(self, **what: object) -> None:
        """What router.py has seen."""
        (self.run / "router-status.json").write_text(json.dumps({"lan": "127.0.1.1/24", "front": "192.168.10.50/24", "clash": [], "at": int(time.time()), "result": None, "open": True,
                                                                 "wifi": {"at": None, "radios": [], "networks": [], "ways": []}, "uplink": {"name": None, "radio": None},
                                                                 "free": ["192.168.73.0/24", "192.168.74.0/24", "192.168.83.0/24"]} | what))

    def heard(self, **on: str) -> None:
        """The table of the kernel's bridge: on which port it last heard the MAC address of each of these."""
        def row(mac: str, port: str, own: int) -> bytes:
            return struct.pack("=6s2B4x2B2x", bytes.fromhex(mac.replace(":", "")), PORTS[port] & 255, own, PORTS[port] >> 8, 0)

        (self.net / "br-lan/brforward").write_bytes(
            b"".join(row({"ipad": IPAD, "laptop": LAPTOP, "phone": PHONE}[who][0], port, 0) for who, port in on.items())
            + row("5c:00:00:00:00:99", "lan1", 1))  # the port's own address

    def command(self, action: str) -> None:
        subprocess.run(["/usr/bin/python3", str(APP), action], env=self.env(), check=True)

    def env(self) -> dict[str, str]:
        return {"PATH": f"{self.state}/bin:/usr/bin", "NFT": str(self.nft), "PYTHONDONTWRITEBYTECODE": "1", "APP_STATE": str(self.state / "state.json"),
               "ADGUARD_URL": f"http://127.0.0.1:{self.server.http_port}", "ADGUARD_USER": self.server.user,
               "ADGUARD_PASSWORD": self.server.password, "LAN": "127.0.1.1/24",
               "ADDRESS": "127.0.1.1", "APP_PASSWORD": PASSWORD, "ROUTER_STATUS": str(self.run / "router-status.json"),
               "ROUTER_REQUEST": str(self.run / "router-request"), "PROFILES": str(self.profiles),
               "LEASES": str(self.leases), "NEIGHBOURS": str(self.neighbours), "NETWORK_DEVICES": str(self.net), "WAN_DEVICE": "wan", "LOOK_OUTSIDE": self.look,
               "APP_STATUS": str(self.state / "status.json"), "APP_REQUEST": str(self.run / "request"), "APP_PORT": str(self.port)}

    def start(self) -> None:
        self.proc = subprocess.Popen(["setpriv", "--pdeathsig", "TERM", "/usr/bin/python3", str(APP)],
                                     env=self.env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
             headers: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15, source_address=(source, 0))
        send = {"Content-Type": "application/json", "Cookie": self.cookie} | (headers or {})
        data = None if body is None else json.dumps(body).encode()
        with contextlib.suppress(BrokenPipeError):  # the app may refuse a huge request before it has all of it
            conn.request("GET" if body is None else "POST", path, data, send)
        reply = conn.getresponse()
        data = reply.read()
        if found := re.match(r"(profiles_session=[^;]+)", reply.getheader("Set-Cookie") or ""):
            self.cookie = found[1]
        conn.close()
        return reply.status, json.loads(data) if data[:1] == b"{" else {"page": data.decode(errors="replace")}

    def hosts(self, *devices: tuple[str, str, str], quiet: tuple[str, ...] = ()) -> None:
        """What is on the network: the DHCP server's leases, and who has just been heard
        from. An address in `quiet` has no lease. Waits until the app has looked."""
        self.leases.write_text("".join(f"1798000000 {mac} {ip} {name} 01:{mac}\n" for mac, ip, name in devices if ip not in quiet)
                               + "duid 00:01:00:01:2f\n1798000000 1a2b3c 0001 * 00:01:00:01\n")
        self.neighbours.write_text("IP address HW type Flags HW address Mask Device\n127.0.0.1 0x1 0x2 02:00:00:00:00:fe * wan\n"
                                   "127.0.1.200 0x1 0x0 00:00:00:00:00:00 * br-lan\n"
                                   + "".join(f"{ip} 0x1 0x2 {mac} * br-lan\n" for mac, ip, _ in devices))
        time.sleep(1.6)


def answer(server: agh.TestAGH, name: str, source: str) -> str:
    reply = dns.query.udp(dns.message.make_query(name, "A"), "127.0.0.1", port=server.dns_port,
                          source=source, timeout=10)
    text = str(reply.answer)
    return "blocked" if "0.0.0.0" in text or reply.rcode() == dns.rcode.NXDOMAIN else "safe" if "forcesafesearch" in text else "open"


def expect(server: agh.TestAGH, who: str, ip: str, mode: str) -> None:
    """AdGuard loads changed rules in the background, within a second or two."""
    until = time.monotonic() + 5
    while (got := tuple(answer(server, name, ip) for name in (SCHOOL, GAME, AD))) != EXPECT[mode] and time.monotonic() < until:
        time.sleep(0.1)
    check(f"{who}: {mode}", got == EXPECT[mode], got)


def run(server: agh.TestAGH, app: App) -> None:
    print("Access")
    check("no state without logging in", app.call("/api/state")[0] == 401)
    check("no changes without logging in", app.call("/api/devices/put", {"mac": IPAD[0], "name": "X"})[0] == 401)
    check("nor any for the internet, before anything else", app.call("/api/modes", {"track": "internet", "changes": []})[0] == 401)
    check("a wrong PIN is refused", app.call("/api/login", {"password": "wrong"})[0] == 401)
    check("a form post from another site is refused",
          app.call("/api/login", {"password": PASSWORD}, headers={"Content-Type": "text/plain"})[0] == 415)
    check("the right one is accepted", app.call("/api/login", {"password": PASSWORD})[0] == 200)
    check("a huge request is refused", app.call("/api/login", {"password": "x" * 600_000})[0] == 413)
    check("nobody can send a device list", app.call("/router/devices", {}, OUTSIDE)[0] == 404)
    for _ in range(3):
        app.call("/api/login", None, headers={})
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", app.port), timeout=5) as raw:
            raw.sendall(b"POST /api/login HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n" + b"[" * 1000)
            raw.recv(100)
    check("JSON within JSON within JSON does no harm", app.proc.poll() is None and app.call("/api/state")[0] == 200)
    with socket.create_connection(("127.0.0.1", app.port), timeout=5) as raw:
        raw.sendall(b"GET /setup HTTP/1.1\r\nX: " + b"x" * 5000)
        check("nor does a header that does not end", b" 431 " in raw.recv(100))
    for path in ("/api/login", "/api/claim", "/api/library/restore"):
        check(f"nobody can send much to {path} without logging in", app.call(path, {"x": "y" * 2000}, headers={"Cookie": ""})[0] in (401, 413))
    check("files outside static/ are not served", app.call("/../server.py")[0] == 404)
    for _ in range(8):
        app.call("/api/login", {"password": "guess"}, "127.0.1.99")
    check("guessing is stopped", app.call("/api/login", {"password": PASSWORD}, "127.0.1.99")[0] == 429)
    said = [app.call("/api/login", {"password": "guess"}, f"127.0.1.{150 + i // 7}")[0] for i in range(40)]
    check("also with one address after another", said == [401] * 32 + [429] * 8, said)  # with the eight above
    check("which says so", "in this house" in app.call("/api/login", {"password": PASSWORD}, "127.0.1.190")[1]["error"])
    check("who is logged in goes on", app.call("/api/state")[0] == 200)
    app.stop()
    app.start()
    for _ in range(50):  # it reads the devices a moment after that
        if app.call("/api/state")[1]["strangers"]:
            break
        time.sleep(.1)

    print("Before anything is set up")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    state = app.call("/api/state")[1]
    check("the three devices are listed", [d["name"] for d in state["strangers"]] == ["iPad", "laptop", "Pixel"], state["strangers"])
    links = lambda: {d["name"]: d["link"] for d in app.call("/api/state")[1]["strangers"]}
    check("how they are connected is not known yet", set(links().values()) == {None}, links())
    app.heard(ipad="wl0", laptop="lan2", phone="eth5")
    time.sleep(1.6)
    known = {"iPad": "wifi", "laptop": "2", "Pixel": "eth5"}
    check("then each has its port, or Wi-Fi", links() == known, links())
    app.heard()
    time.sleep(1.6)
    check("which stays when it is silent", links() == known, links())
    (app.net / "lan2/carrier").write_text("0\n")
    app.heard(ipad="lan1")
    time.sleep(1.6)
    check("until its cable is out, or it is elsewhere", links() == known | {"laptop": None, "iPad": "1"}, links())
    (app.net / "lan2/carrier").write_text("1\n")
    (app.net / "br-lan/brforward").rename(app.net / "away")
    time.sleep(1.6)
    check("a router without such a table is no problem", app.call("/api/state")[0] == 200 and links()["iPad"] == "1", links())
    (app.net / "away").rename(app.net / "br-lan/brforward")
    expect(server, "an unknown device", IPAD[1], "adguard")
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "study"}]})
    expect(server, "an unknown device, Everything else on study", IPAD[1], "study")
    expect(server, "the router's own lookups then", OUTSIDE, "adguard")

    print("Pairing with a code")
    state = app.call("/api/pairing/start", {})[1]
    code = state["pairing"]["code"]
    wrong = f"{(int(code) + 1) % 10**6:06}"
    check("a wrong code is refused", app.call("/api/claim", {"code": wrong}, IPAD[1])[0] == 400)
    check("a device outside the network is refused", app.call("/api/claim", {"code": code})[0] == 400)
    said = app.call("/api/claim", {"code": code}, "127.0.1.99")
    check("one whose address is not in the router's lists is told so", said[0] == 400 and "Wi-Fi off and on" in said[1]["error"], said)
    guesses = [app.call("/api/claim", {"code": wrong}, "127.0.1.98")[0] for _ in range(12)]
    check("one device that guesses is stopped", guesses == [400] * 10 + [429] * 2, guesses)
    check("the right code is taken", app.call("/api/claim", {"code": f"{code[:3]} {code[3:]}"}, IPAD[1])[0] == 200)
    pairing = app.call("/api/state")[1]["pairing"]
    check("the parent's page sees which device it is", (pairing["mac"], pairing["host_name"]) == (IPAD[0], "iPad"), pairing)
    status, state = app.call("/api/devices/put", {"mac": IPAD[0], "name": "Blue iPad", "mode": "study"})
    check("the device is added", status == 200 and state["devices"][0]["name"] == "Blue iPad", state)
    app.call("/api/devices/put", {"mac": LAPTOP[0], "name": "Laptop", "mode": "adguard"})
    expect(server, "a device set up to start on AdGuard", LAPTOP[1], "adguard")
    linked = lambda: {d["name"]: (d["link"], d["linked"]) for d in app.call("/api/state")[1]["devices"]}
    app.heard(ipad="lan1", laptop="lan2")
    time.sleep(1.6)
    check("each has its port", linked() == {"Blue iPad": ("1", True), "Laptop": ("2", True)}, linked())
    app.heard()
    app.stop()
    app.start()
    time.sleep(FIRST_ROUND)
    check("also one that sleeps while the app starts again", linked() == {"Blue iPad": ("1", True), "Laptop": ("2", True)}, linked())
    (app.net / "lan2/carrier").write_text("0\n")
    time.sleep(1.6)
    check("one whose cable is out was there last", linked()["Laptop"] == ("2", False), linked())
    (app.net / "lan2/carrier").write_text("1\n")
    app.heard(laptop="lan2")
    check("the device's own page shows its mode",
          app.call("/api/device", source=IPAD[1])[1] == {"known": True, "name": "Blue iPad", "next": None, "profile": {
              "id": "study", "name": "Study", "says": "A short list of sites, and nothing else.",
              "color": "#17594a", "picture": "/pictures/book.svg", "own": False}, "internet": {"mode": "on", "next": None}})
    check("the parent's page gives the setup page's address", state["setup_url"] == f"http://127.0.1.1:{app.port}/setup", state["setup_url"])
    check("and that opens", "Set up this device" in app.call("/setup")[1]["page"])

    ipad, laptop = IPAD[0], LAPTOP[0]
    print("Switching")
    for a, b in (("study", "adguard-off"), ("adguard", "study"), ("adguard-off", "adguard")):
        started = time.monotonic()
        app.call("/api/modes", {"changes": [{"mac": ipad, "mode": a}, {"mac": laptop, "mode": b}]})
        spent = time.monotonic() - started
        expect(server, f"the iPad ({spent * 1000:.0f} ms)", IPAD[1], a)
        expect(server, "the laptop", LAPTOP[1], b)
    expect(server, "the phone nobody set up", PHONE[1], "study")
    check("an unknown profile is refused", app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "party"}]})[0] == 400)

    print("Timers")
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "study"}]})
    state = app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "adguard-off", "until": time.time() + 3}]})[1]
    check("a timer goes back to the mode before", state["devices"][0]["then"] == "study", state["devices"][0])
    expect(server, "the iPad during the timer", IPAD[1], "adguard-off")
    time.sleep(5)
    expect(server, "the iPad after the timer", IPAD[1], "study")
    check("a time in the past is refused",
          app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "adguard-off", "until": 5}]})[0] == 400)

    print("Schedules")
    others = "others"

    def mode_all(mode: str, *macs: str) -> None:
        app.call("/api/modes", {"changes": [{"mac": m, "mode": mode} for m in macs]})

    mode_all("adguard", ipad, laptop)
    if time.localtime().tm_sec > 50:  # leave time to set up before the minute
        time.sleep(12)
    soon = (time.localtime().tm_hour * 60 + time.localtime().tm_min + 1) % 1440
    later, before = (soon + 600) % 1440, (soon - 60) % 1440

    def plan(mac: str, *changes: tuple[int, str | None], follows: bool = True) -> tuple[int, dict]:
        return app.call("/api/schedule", {"mac": mac, "follows": follows,
                                          "changes": [{"at": at, "mode": mode} for at, mode in changes]})

    # Everyone goes off for ten hours; the laptop has a period of its own around that time.
    app.call("/api/devices/put", {"mac": PHONE[0], "name": "Phone", "mode": "study"})
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "adguard", "minutes": 300, "then": "study"}]})
    plan("all", (soon, "adguard-off"), (later, None))
    plan(laptop, (before, "adguard"), ((soon + 5) % 1440, None))
    plan(PHONE[0], follows=False)
    status, state = plan(others, (soon, "adguard-off"), (later, "study"))
    check("the next change is announced",
          status == 200 and [d["next"] and d["next"]["mode"] for d in state["devices"]] == ["adguard-off", "adguard-off", None], state)
    expect(server, "the iPad before the time", IPAD[1], "adguard")
    time.sleep(62 - time.localtime().tm_sec)
    expect(server, "the iPad after it, its timer ended", IPAD[1], "adguard-off")
    expect(server, "the laptop, inside a period of its own", LAPTOP[1], "adguard")
    expect(server, "the phone, which does not follow schedules", PHONE[1], "study")
    expect(server, "a device nobody set up, by its own schedule", "127.0.1.77", "adguard-off")
    causes = {(tuple(e["about"]), e["by"]) for e in app.call("/api/history")[1]["history"] if " → " in e["what"]}
    check("the history says which were by timer and by schedule", {(("Blue iPad",), "Timer"), (("Blue iPad",), "House schedule"),
          (("Everything else",), "Its own schedule")} <= causes, causes)
    after = app.call("/api/state")[1]["devices"][0]["next"]
    check("after the period comes the mode from before it", after["mode"] == "study", after)
    mode_all("study", ipad, others)
    time.sleep(3)
    expect(server, "the iPad, switched by hand during the period", IPAD[1], "study")
    app.call("/api/devices/remove", {"mac": PHONE[0]})

    def restart(schedules_on: bool) -> None:
        """As if the app had been stopped since yesterday."""
        app.stop()
        file = app.state / "state.json"
        saved = json.loads(file.read_text())
        saved["schedules_on"] = schedules_on
        saved["devices"][0]["since"] -= 86400
        file.write_text(json.dumps(saved))
        app.start()
        time.sleep(FIRST_ROUND)

    restart(schedules_on=False)
    expect(server, "a missed change with all schedules off", IPAD[1], "study")
    app.call("/api/schedules", {"on": True})
    time.sleep(1.5)
    expect(server, "switching schedules on changes nothing by itself", IPAD[1], "study")
    restart(schedules_on=True)
    expect(server, "a change missed while the app was stopped", IPAD[1], "adguard-off")
    for bad in ([(1440, "adguard")], [(5, "x")], [(5, "adguard"), (5, "adguard-off")]):
        if plan(ipad, *bad)[0] != 400:
            check(f"a bad schedule is refused: {bad}", False)
    check("'Everything else' cannot be removed", app.call("/api/devices/remove", {"mac": others})[0] == 400)
    for mac in ("all", ipad, laptop, others):
        plan(mac)

    print("Addresses change")
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "adguard-off"}, {"mac": laptop, "mode": "study"}]})
    app.hosts((IPAD[0], "127.0.1.21", "iPad"), (*LAPTOP, "laptop"))
    expect(server, "the iPad at its new address", "127.0.1.21", "adguard-off")
    expect(server, "its old address", IPAD[1], "study")
    app.hosts((IPAD[0], LAPTOP[1], "iPad"), (LAPTOP[0], "127.0.1.21", "laptop"))
    expect(server, "the two swap: the iPad", LAPTOP[1], "adguard-off")
    expect(server, "the two swap: the laptop", "127.0.1.21", "study")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (PHONE[0], IPAD[1], "Pixel"))
    expect(server, "an address two devices claim", IPAD[1], "study")
    app.hosts((*IPAD, "iPad"), (LAPTOP[0], "127.0.1.23", "*"), quiet=("127.0.1.23",))
    expect(server, "a device with a fixed address, which has no lease", "127.0.1.23", "study")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))

    print("Names and removing")
    check("rename", app.call("/api/devices/put", {"mac": ipad, "name": "Red iPad"})[0] == 200)
    expect(server, "the iPad after the rename", IPAD[1], "adguard-off")
    check("a name twice is refused", app.call("/api/devices/put", {"mac": PHONE[0], "name": "red ipad"})[0] == 400)
    app.call("/api/modes", {"changes": [{"mac": laptop, "mode": "adguard-off"}]})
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
    expect(server, "the iPad with the app stopped", IPAD[1], "adguard-off")
    app.start()
    status, state = app.call("/api/state")
    check("still logged in, devices remembered", status == 200 and len(state["devices"]) == 1, state)
    server.api("clients/delete", {"name": "Red iPad"})

    def repaired() -> None:  # sooner than its next round
        app.stop()
        app.start()
        time.sleep(FIRST_ROUND)

    repaired()
    expect(server, "a client deleted in AdGuard comes back", IPAD[1], "adguard-off")
    time.sleep(2)
    check("no problems reported", app.call("/api/state")[1]["problems"] == [], app.call("/api/state")[1]["problems"])
    rules = server.api("filtering/status")["user_rules"]
    server.api("filtering/set_rules", {"rules": ["||mine.example^", *rules[:2], "", "@@||mine2.example^"]})
    repaired()
    expect(server, "rules spoilt in AdGuard's page come back", LAPTOP[1], "study")
    now = server.api("filtering/status")["user_rules"]
    check("and a person's own rules stay", sorted(now) == sorted([*rules, "||mine.example^", "", "@@||mine2.example^"]), now)
    server.api("protection", {"enabled": False})
    app.stop()
    app.start()
    time.sleep(FIRST_ROUND)
    check("AdGuard's protection switched off is reported",
          app.call("/api/state")[1]["problems"] == [server_app.PROTECTION_OFF])
    switch = lambda: app.call("/api/state")[1]["protection"]
    check("and its switch in the app is off", switch() == {"on": False, "until": None}, switch())
    now = app.call("/api/protection", {"on": True})[1]
    check("the app switches it on", now["protection"]["on"] and not now["problems"] and server.api("status")["protection_enabled"], now["protection"])
    expect(server, "and study holds again", LAPTOP[1], "study")
    now = app.call("/api/protection", {"on": False, "minutes": 10})[1]
    left = server.api("status")
    check("the app switches it off for ten minutes", not left["protection_enabled"] and 590_000 < left["protection_disabled_duration"] <= 600_000
          and 590 < now["protection"]["until"] - time.time() <= 601 and now["problems"] == [server_app.PROTECTION_OFF], (left, now["protection"]))
    expect(server, "nothing is then blocked", LAPTOP[1], "adguard-off")
    server.api("protection", {"enabled": False, "duration": 1000})
    time.sleep(1.5)
    app.stop()
    app.start()
    time.sleep(FIRST_ROUND)
    check("when AdGuard has switched it on again, the app shows it", switch() == {"on": True, "until": None} and not app.call("/api/state")[1]["problems"], switch())
    for wrong in ({"on": False, "minutes": 0}, {"on": False, "minutes": 5000}, {"on": True, "minutes": 5}, {}):
        check(f"refused: {wrong}", app.call("/api/protection", wrong)[0] == 400 and switch()["on"])
    names = {c["name"] for c in server.api("clients")["clients"]}
    app.call("/api/devices/remove", {"mac": ipad})
    left = {c["name"] for c in server.api("clients")["clients"]}
    check("removing a device removes only its client", names - left == {"Red iPad"} and "Printer" in left, left)


def counted(app: App, *rows: tuple[str, str | None, str, int]) -> None:
    """What the firewall's counters say from now on. Waits until the app has read them."""
    (app.table.parent / "counters").write_text(json.dumps(rows))
    time.sleep(server_app.COUNT_SECONDS + 1)


def online(server: agh.TestAGH, app: App) -> None:
    """The internet of each device, apart from its profile, and what the devices did."""
    print("The internet")
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    for (mac, _), name in ((IPAD, "Net iPad"), (LAPTOP, "Net laptop")):
        app.call("/api/devices/put", {"mac": mac, "name": name, "mode": "adguard"})
    ipad, laptop = IPAD[0], LAPTOP[0]

    def shut() -> tuple[list[str], list[str] | None]:
        """Who is off, and who is known if all others are off."""
        text = app.table.read_text()
        macs = lambda name: sorted(re.findall(r"[0-9a-f:]{17}", re.search(rf"set {name} {{.*", text)[0]))
        return macs("off"), macs("known") if "!= @known goto refuse" in text else None

    def change(*changes: dict) -> tuple[int, dict]:
        return app.call("/api/modes", {"track": "internet", "changes": list(changes)})

    check("at first everyone has it", shut() == ([], None), shut())
    status, state = change({"mac": ipad, "mode": "off"})
    device = lambda mac: next(d for d in app.call("/api/state")[1]["devices"] if d["mac"] == mac)
    check("off for one", status == 200 and shut() == ([ipad], None) and device(ipad)["internet"]["mode"] == "off", (status, shut()))
    check("its profile is as before, and switches meanwhile", device(ipad)["mode"] == "adguard"
          and app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "study"}]})[0] == 200 and shut() == ([ipad], None))
    expect(server, "the iPad then", IPAD[1], "study")
    check("the device's own page says it", app.call("/api/device", source=IPAD[1])[1]["internet"] == {"mode": "off", "next": None})
    change({"mac": "others", "mode": "off"})
    check("off for everything else: only those that are set up are known", shut() == ([ipad], sorted([ipad, laptop])), shut())
    app.call("/api/devices/put", {"mac": PHONE[0], "name": "Net phone"})
    check("a device that is set up then gets it", shut() == ([ipad], sorted([ipad, laptop, PHONE[0]])), shut())
    app.call("/api/devices/remove", {"mac": PHONE[0]})
    check("and loses it when it is removed", shut() == ([ipad], sorted([ipad, laptop])), shut())
    change({"mac": ipad, "mode": "on"}, {"mac": "others", "mode": "on"})
    check("on again", shut() == ([], None), shut())
    for bad in ({"mac": ipad, "mode": "study"}, {"mac": ipad, "mode": "off", "then": "adguard", "minutes": 5}, {"mac": "nobody", "mode": "off"}):
        check(f"refused: {bad}", change(bad)[0] in (400, 404) and shut() == ([], None))
    check("a kind that is not there is refused", app.call("/api/modes", {"track": "power", "changes": [{"mac": ipad, "mode": "off"}]})[0] == 400)
    refuses = app.table.parent / "refuses"
    refuses.write_text("Error: Could not process rule: Operation not permitted")
    status, said = change({"mac": ipad, "mode": "off"})
    check("a firewall that refuses is named, with its reason", status == 500 and "Operation not permitted. Nothing was changed" in said["error"], said)
    refuses.unlink()
    check("and nothing is changed", device(ipad)["internet"]["mode"] == "on" and shut() == ([], None))
    app.state.chmod(0o500)
    status, said = change({"mac": ipad, "mode": "off"})
    app.state.chmod(0o700)
    check("with full storage it can be switched all the same, and the page says what that means", status == 200 and shut() == ([ipad], None)
          and any("lost when the router restarts" in p for p in said["problems"]), (status, said, shut()))
    check("and back", change({"mac": ipad, "mode": "on"})[0] == 200 and shut() == ([], None))

    print("Its timers and schedules")
    now = change({"mac": ipad, "mode": "off", "until": time.time() + 3})[1]["devices"][0]["internet"]
    check("a timer goes back to on", now["then"] == "on" and now["next"]["mode"] == "on" and shut() == ([ipad], None), now)
    time.sleep(5)
    check("and does", shut() == ([], None) and device(ipad)["internet"]["mode"] == "on")
    if time.localtime().tm_sec > 50:
        time.sleep(12)
    soon = (time.localtime().tm_hour * 60 + time.localtime().tm_min + 1) % 1440
    night = [{"at": soon, "mode": "off"}, {"at": (soon + 600) % 1440, "mode": None}]
    app.call("/api/schedule", {"track": "internet", "mac": "all", "changes": night})
    app.call("/api/schedule", {"track": "internet", "mac": laptop, "follows": False, "changes": []})
    state = app.call("/api/state")[1]
    check("the house's internet schedule is not that of the profiles", state["internet_schedule"] == sorted(night, key=lambda c: c["at"]) and state["schedule"] == [], state["internet_schedule"])
    check("a schedule with a profile in it is refused", app.call("/api/schedule", {"track": "internet", "mac": "all", "changes": [{"at": 5, "mode": "study"}]})[0] == 400)
    time.sleep(62 - time.localtime().tm_sec)
    check("at the time, off for those that follow it", shut() == ([ipad], None), shut())
    check("and no profile changes", (device(ipad)["mode"], device(laptop)["mode"]) == ("study", "adguard"))
    change({"mac": ipad, "mode": "on"})
    time.sleep(2)
    check("on by hand, it stays on", shut() == ([], None))
    app.call("/api/schedule", {"track": "internet", "mac": "all", "changes": []})
    log = [(e["about"][0], e["what"], e["by"]) for e in app.call("/api/history")[1]["history"]]
    for entry in (("Net iPad", "Internet off", "House schedule"), ("Net iPad", "Internet on", "Timer"), ("Everything else", "Internet off", "From 127.0.0.9"),
                  ("Net laptop", "Its internet schedule is off", "From 127.0.0.9")):
        check(f"the history has: {', '.join(entry)}", entry in log, log[:12])
    check("and the schedule in words", any(a == "House internet schedule" and w.startswith("nothing → internet off {m:") for a, w, _ in log), log[:12])

    print("The app stops, crashes and starts")
    change({"mac": ipad, "mode": "off"})
    app.stop()
    check("stopped, it leaves nobody shut out", not app.table.exists())
    app.start()
    time.sleep(FIRST_ROUND)
    check("started, it does what was set", shut() == ([ipad], None), shut())
    app.proc.kill()
    app.proc.wait()
    check("a crash changes nothing", shut() == ([ipad], None))
    app.start()
    time.sleep(FIRST_ROUND)
    app.table.unlink()
    time.sleep(server_app.COUNT_SECONDS + 2)
    check("a table that was taken out comes back", shut() == ([ipad], None))
    state, modes = app.state / "state.json", lambda: [(d["name"], d["mode"]) for d in app.call("/api/state")[1]["devices"]]
    for what, harm in (("gone, as the power may leave it", state.unlink), ("empty", lambda: state.write_text(""))):
        before = modes()
        app.stop()
        harm()
        app.start()
        time.sleep(FIRST_ROUND)
        said = [p for p in app.call("/api/state")[1]["problems"] if "is damaged" in p]
        check(f"with its file {what}, it has the one before", modes() == before and bool(said) == (what == "empty"), (modes(), said))

    print("What the devices did")
    use = lambda mac: app.call("/api/traffic?" + f"who={mac}&tier=minute")[1]
    total = lambda mac: (sum(use(mac)["down"]), sum(use(mac)["up"]))
    before = {who: total(who) for who in (ipad, laptop, "others", "all")}
    more = lambda who: tuple(now - was for now, was in zip(total(who), before[who], strict=True))
    (app.table.parent / "counters").write_text("[]")
    counted(app, ("up4", ipad, IPAD[1], 1000), ("down4", None, IPAD[1], 50_000), ("up6", ipad, "2001:db8::1", 10), ("down6", None, "2001:db8::1", 500),
            ("up4", PHONE[0], PHONE[1], 7), ("down4", None, PHONE[1], 70), ("down4", None, "127.0.1.99", 9999))
    check("received and sent, by IPv4 and IPv6", more(ipad) == (50_500, 1010), more(ipad))
    check("those nobody set up are together, one that sent nothing waits", more("others") == (70, 7), more("others"))
    counted(app, ("up4", ipad, IPAD[1], 1500), ("down4", None, IPAD[1], 90_000))
    check("only what is new counts, and one that ran out and starts again", more(ipad) == (90_500, 1510), more(ipad))
    check("all together", more("all") == (90_570, 1517), more("all"))
    today = device(ipad)["use"]
    check("the list has today's and now", today["today"] == sum(total(ipad)) and today["down"] > 2000, today)
    was = {who: total(who) for who in (ipad, laptop)}
    counted(app, ("up4", laptop, IPAD[1], 100), ("up4", ipad, IPAD[1], 1500), ("down4", None, IPAD[1], 91_000))
    got = {who: tuple(now - then for now, then in zip(total(who), was[who], strict=True)) for who in was}
    check("an address that goes to another device counts for that one, once", got == {ipad: (0, 0), laptop: (1000, 100)}, got)
    before["all"] = tuple(n + m for n, m in zip(before["all"], (1000, 100), strict=True))
    change({"mac": ipad, "mode": "off"})
    app.stop()
    app.start()
    time.sleep(FIRST_ROUND)
    check("a restart of the app keeps the numbers", more(ipad) == (90_500, 1510), more(ipad))
    change({"mac": ipad, "mode": "on"})
    for bad in ("who=nobody&tier=minute", f"who={ipad}&tier=year"):
        check(f"refused: {bad}", app.call(f"/api/traffic?{bad}")[0] in (400, 404))
    check("not without logging in", app.call(f"/api/traffic?who={ipad}&tier=minute", headers={"Cookie": ""})[0] == 401
          and app.call(f"/api/lookups?who={ipad}", headers={"Cookie": ""})[0] == 401)

    print("What was looked up")
    app.call("/api/modes", {"changes": [{"mac": ipad, "mode": "study"}, {"mac": laptop, "mode": "adguard"}, {"mac": "others", "mode": "adguard"}]})
    expect(server, "the iPad", IPAD[1], "study")
    expect(server, "the laptop", LAPTOP[1], "adguard")
    for name, source in ((SCHOOL, IPAD[1]), (GAME, IPAD[1]), (AD, LAPTOP[1]), ("www.reddit.com", LAPTOP[1]), ("net-laptop.example", IPAD[1]), ("phone.example", PHONE[1]),
                         ("router.example", OUTSIDE)):
        answer(server, name, source)
    look = lambda who, more="": app.call(f"/api/lookups?who={who}{more}")[1]
    latest = lambda who: {line["site"]: line["why"] for line in reversed(look(who)["lines"])}
    mine = latest(ipad)
    check("one device's own, and why", mine.get(SCHOOL) == "" and mine.get(GAME) == "By its profile", mine)
    theirs = latest(laptop)
    check("another's, with the list and the service that blocked", theirs.get(AD) == "By a filter list" and theirs.get("www.reddit.com") == "Blocked service: Reddit"
          and "net-laptop.example" not in theirs, theirs)
    lines = look("all")["lines"]
    check("all together, with whose, but not the router's own", {("Net iPad", GAME), ("Everything else", "phone.example")} <= {(x["who"], x["site"]) for x in lines}
          and "router.example" not in {x["site"] for x in lines})
    check("which of those nobody set up", next(x for x in lines if x["site"] == "phone.example")["host"] == "Pixel", lines[:3])
    only = look(ipad, "&blocked=1")["lines"]
    check("only the blocked", only and all(x["why"] for x in only) and GAME in {x["site"] for x in only}, only[:3])
    for _ in range(1300):
        answer(server, SCHOOL, IPAD[1])
    check("the same site many times is one line a minute", 1 <= len([x for x in look(ipad)["lines"] if x["site"] == SCHOOL and x["times"] > 100]) <= 3, look(ipad)["lines"][:3])
    seen, older, rounds = set(), "", 0
    while rounds < 20:
        part = look(laptop, f"&older={older}" if older else "")
        seen |= {x["site"] for x in part["lines"]}
        rounds, older = rounds + 1, part["older"].replace("+", "%2B")
        if not older:
            break
    check("further back, page by page, to the end", AD in seen and not older, (rounds, older))
    check("a place that is none is refused", app.call(f"/api/lookups?who={ipad}&older=x%26search=y")[0] == 400)
    quiet = server.api("querylog/config")
    server.api("querylog/config/update", quiet | {"enabled": False}, "PUT")
    status, said = app.call(f"/api/lookups?who={ipad}")
    check("AdGuard without a log is said, with what to do", status == 400 and "keeps no log" in said["error"], said)
    server.api("querylog/config/update", quiet | {"enabled": True, "anonymize_client_ip": True}, "PUT")
    answer(server, SCHOOL, IPAD[1])
    status, said = app.call(f"/api/lookups?who={ipad}")
    check("so is one that hides the devices", status == 400 and "Anonymize client IP" in said["error"], said)
    activity.count(server.api, activity.Traffic(app.state / "none"), {})
    server.api("querylog/config/update", quiet | {"enabled": True, "anonymize_client_ip": False}, "PUT")
    row = {"time": "2026-10-20T12:00:00+02:00", "reason": "NotFilteredNotFound", "client_info": None}
    asked = []
    late = activity.Traffic(app.state / "none")
    late.counted = 1.0
    activity.count(lambda path: asked.append(path) or {"data": [row], "oldest": "" if len(asked) > 1 else row["time"]}, late, {})
    check("east of Greenwich the count goes on to the next page", asked[1:] and asked[1].endswith("%2B02%3A00"), asked)

    counts = activity.Traffic(app.state / "none")
    owners = {"Net iPad": ipad, "Net laptop": laptop, "Everything else": "others"}
    activity.count(server.api, counts, owners)
    check("what was there before the first look is not counted", not counts.rings)
    for name, source in ((GAME, IPAD[1]), (GAME, IPAD[1]), (SCHOOL, IPAD[1]), (AD, LAPTOP[1])):
        answer(server, name, source)
    activity.count(server.api, counts, owners)
    activity.count(server.api, counts, owners)
    numbers = {who: [sum(counts.show(who, "quarter")[k]) for k in ("lookups", "blocked")] for who in (ipad, laptop, "all")}
    check("each lookup is counted once", numbers == {ipad: [3, 2], laptop: [1, 1], "all": [4, 3]}, numbers)
    ring = activity.Ring(60, 5, 1)
    for at, n in ((600, 1), (610, 2), (660, 4), (840, 8)):
        ring.add(at, [n])
    check("a ring of minutes drops what is older", (ring.show(840)[0], ring.show(960)[0], ring.show(9000)[0]) == ([3, 4, 0, 0, 8], [0, 0, 8, 0, 0], [0] * 5))
    for mac in (ipad, laptop):
        app.call("/api/devices/remove", {"mac": mac})


def speed(app: App) -> None:
    """Longer than the 30 seconds between two of the app's own repairs."""
    print("Speed")
    slowest, end, turn = 0.0, time.monotonic() + 35, 0
    while time.monotonic() < end:
        for path, body in (("/api/modes", {"changes": [{"mac": "others", "mode": ("study", "adguard")[turn % 2]}]}), ("/api/state", None),
                           ("/api/explain", None)):
            start = time.monotonic()
            app.call(path, body)
            slowest = max(slowest, time.monotonic() - start)
        turn += 1
        time.sleep(0.2)
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "adguard"}]})
    check("every answer comes within half a second", slowest < 0.5, f"{slowest:.2f} s")


def trouble(server: agh.TestAGH, app: App) -> None:
    """Things that go wrong around the app. None may stop the other devices."""
    print("Trouble around the app")
    everyone = ((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    app.hosts(*everyone)
    for (mac, _), name in ((IPAD, "Blue iPad"), (LAPTOP, "Laptop")):
        app.call("/api/devices/put", {"mac": mac, "name": name, "mode": "study"})

    def mode(mac: str, to: str) -> int:
        return app.call("/api/modes", {"changes": [{"mac": mac, "mode": to}]})[0]

    def problems() -> str:
        app.stop()
        app.start()
        time.sleep(FIRST_ROUND)
        return " ".join(app.call("/api/state")[1]["problems"])

    mode("others", "adguard")
    app.hosts()
    expect(server, "the iPad after it leaves the network", IPAD[1], "study")
    check("its address is still shown", app.call("/api/state")[1]["devices"][0]["ip"] == IPAD[1])
    app.hosts((*IPAD, "iPad"), (LAPTOP[0], IPAD[1], "laptop"))
    check("two devices with one address are reported", "the same address" in problems())
    app.hosts(*everyone)
    check("and that goes away", problems() == "")

    # Clients that someone made by hand in AdGuard.
    server.api("clients/add", {"name": "Printer room", "ids": ["127.0.3.7"], "tags": ["user_child"], "upstreams": [],
                               "use_global_settings": True, "use_global_blocked_services": True})
    problems()
    expect(server, "a client with a tag the app also uses", "127.0.3.7", "adguard")
    expect(server, "the iPad, its profile's tag changed", IPAD[1], "study")
    app.hosts((IPAD[0], "127.0.1.61", "iPad"), (*LAPTOP, "laptop"))
    server.api("clients/add", {"name": "Old entry", "ids": ["127.0.1.62"], "tags": [], "upstreams": [],
                               "use_global_settings": True, "use_global_blocked_services": True})
    app.hosts((IPAD[0], "127.0.1.62", "iPad"), (*LAPTOP, "laptop"))
    check("a hand-made client with a device's address is named", "Old entry" in problems())
    check("other devices can still be switched", mode(LAPTOP[0], "adguard-off") == 200)
    expect(server, "the laptop meanwhile", LAPTOP[1], "adguard-off")
    server.api("clients/delete", {"name": "Old entry"})
    check("without it all is well", problems() == "")
    expect(server, "the iPad then", "127.0.1.62", "study")
    app.hosts(*everyone)

    # AdGuard did what was asked, but the answer was lost: a client under another name.
    have = next(c for c in server.api("clients")["clients"] if c["name"] == "Laptop")
    server.api("clients/update", {"name": "Laptop", "data": {**have, "name": "Elsewhere"}})
    check("a client renamed behind the app's back is put right", mode(LAPTOP[0], "study") == 200
          and "Elsewhere" not in {c["name"] for c in server.api("clients")["clients"]})
    expect(server, "the laptop after it", LAPTOP[1], "study")

    state = app.state / "state.json"
    app.state.chmod(0o500)
    status, said = app.call("/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "adguard-off"}]})
    check("a full disk refuses a change in words", status == 500 and "could not save" in said["error"], said)
    expect(server, "and leaves the profile", LAPTOP[1], "study")
    app.state.chmod(0o700)

    app.stop()
    data = json.loads(state.read_text())
    minute = (time.localtime().tm_hour * 60 + time.localtime().tm_min - 5) % 1440
    data["devices"][0] |= {"since": int(time.time()) - 3600, "follows": True,
                           "schedule": sorted([{"at": minute, "mode": "adguard-off"}, {"at": (minute + 600) % 1440, "mode": None}],
                                              key=lambda c: c["at"])}
    state.write_text(json.dumps(data))
    app.start()
    time.sleep(FIRST_ROUND)
    app.call("/api/schedules", {"on": False})
    now = app.call("/api/schedules", {"on": True})[1]["devices"][0]
    check("schedules off and on within a period: it still ends", now["mode"] == "adguard-off" and now["next"] and now["next"]["mode"] == "study", now)

    app.stop()
    state.unlink()
    state.with_suffix(".old").unlink()
    app.cookie = ""
    app.start()
    app.call("/api/login", {"password": PASSWORD})
    app.hosts(*everyone)
    check("after a new start a device can be added again under another name",
          app.call("/api/devices/put", {"mac": IPAD[0], "name": "Tablet", "mode": "study"})[0] == 200)
    names = {c["name"] for c in server.api("clients")["clients"]}
    check("and its old client is gone", "Tablet" in names and "Blue iPad" not in names, names)
    app.call("/api/devices/remove", {"mac": IPAD[0]})
    for name in ("Printer room", "Laptop"):
        server.api("clients/delete", {"name": name})


def round_four(server: agh.TestAGH, app: App) -> None:
    """What AdGuard's own pages, the router, the clock and a child can do to it."""
    print("AdGuard's own allow rules, clients and settings")
    everyone = ((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    app.hosts(*everyone)
    app.call("/api/devices/put", {"mac": IPAD[0], "name": "Tablet", "mode": "study"})
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "adguard"}]})
    rules = server.api("filtering/status")["user_rules"]

    def problems() -> str:
        app.stop()
        app.start()
        time.sleep(FIRST_ROUND)
        return " ".join(app.call("/api/state")[1]["problems"])

    def settled(name: str, source: str, want: str) -> bool:
        until = time.monotonic() + 5
        while (got := answer(server, name, source)) != want and time.monotonic() < until:
            time.sleep(0.1)
        return got == want

    server.api("filtering/set_rules", {"rules": [*rules, f"@@||{GAME}^", f"@@||{AD}^"]})
    check("an allow rule opens an advertiser on AdGuard", settled(AD, LAPTOP[1], "open"))
    expect(server, "but nothing on Study", IPAD[1], "study")
    check("safe search holds on Study", settled("www.google.com", IPAD[1], "safe") and settled("google.com", IPAD[1], "safe"))
    check("and the page does not name it as open", app.call("/api/explain")[1]["opens"] == [], app.call("/api/explain")[1]["opens"])
    server.api("filtering/set_rules", {"rules": [*rules, f"@@||{GAME}^$important"]})  # as the Unblock button writes it
    check("AdGuard's Unblock opens a site on Study too", settled(GAME, IPAD[1], "open"))
    check("and the page names it", app.call("/api/explain")[1]["opens"] == [f"@@||{GAME}^$important"], app.call("/api/explain")[1]["opens"])
    server.api("filtering/set_rules", {"rules": [*rules, "||rule.example^$dnsrewrite=1.2.3.4", "||shut.example^$dnsrewrite=NXDOMAIN",
                                                 "@@||important.example^"]})
    server.api("rewrite/add", {"domain": "self.example", "answer": "self.example", "enabled": True})  # an exception, not an answer
    for name, on in (("site.example", True), ("off.example", False)):
        server.api("rewrite/add", {"domain": name, "answer": "1.2.3.4", "enabled": on})
    check("so does a DNS rewrite, and a rule with one", settled("rule.example", IPAD[1], "open") and settled("site.example", IPAD[1], "open"))
    check("but not one that is off, or blocks, or a plain allow rule",
          all(settled(n, IPAD[1], "blocked") for n in ("off.example", "important.example", "self.example")) and settled("shut.example", IPAD[1], "blocked"))
    named = app.call("/api/explain")[1]["opens"]
    check("the page names just those", named == ["||rule.example^$dnsrewrite=1.2.3.4", "site.example → 1.2.3.4"], named)
    server.api("rewrite/delete", {"domain": "self.example", "answer": "self.example", "enabled": True})
    for name, on in (("site.example", True), ("off.example", False)):
        server.api("rewrite/delete", {"domain": name, "answer": "1.2.3.4", "enabled": on})
    server.api("filtering/set_rules", {"rules": rules})
    expect(server, "without it Study is whole", IPAD[1], "study")

    basic = {"tags": [], "upstreams": [], "use_global_settings": False, "filtering_enabled": False, "use_global_blocked_services": False}
    server.api("clients/add", {"name": "Left over", "ids": [LAPTOP[0], LAPTOP[1]], **basic})
    expect(server, "a client left by an earlier app decides", LAPTOP[1], "adguard-off")
    said = problems()
    check("and is named", "client Left over decides" in said and "first set up here" in said, said)
    server.api("clients/delete", {"name": "Left over"})
    server.api("clients/add", {"name": "Far printer", "ids": ["127.0.3.8"], **basic})
    check("a client elsewhere is not", problems() == "", problems())
    server.api("clients/delete", {"name": "Far printer"})
    server.api("clients/add", {"name": "The house", "ids": ["127.0.0.0/16"], **basic})
    expect(server, "one for a wider network decides nothing here", LAPTOP[1], "adguard")
    check("and is not named", problems() == "", problems())
    server.api("clients/delete", {"name": "The house"})
    server.api("clients/add", {"name": "A few", "ids": ["127.0.1.0/28"], **basic})
    said = problems()
    check("one for a part of it is", "client A few decides what 127.0.1.0/28" in said, said)
    server.api("clients/delete", {"name": "A few"})
    until = time.monotonic() + 40
    while app.call("/api/state")[1]["problems"] and time.monotonic() < until:
        time.sleep(1)
    check("a warning goes away by itself once its cause is gone", app.call("/api/state")[1]["problems"] == [], app.call("/api/state")[1]["problems"])
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "adguard"}]})
    server.api("clients/delete", {"name": server_app.OTHERS_NAME})
    server.api("clients/add", {"name": "All of them", "ids": ["127.0.1.0/24"], **basic})
    said = problems()
    check("one for the whole network is named, with what to do", "All of them" in said and "id required" not in said and "Remove" in said, said)
    server.api("clients/delete", {"name": "All of them"})
    check("without it all is well", problems() == "", problems())

    server.api("filtering/config", {"enabled": False, "interval": 24})
    said = problems()
    check("AdGuard's filtering switched off is named", "filtering is switched off" in said and not app.call("/api/explain")[1]["filtering"], said)
    server.api("filtering/config", {"enabled": True, "interval": 24})
    check("on again, all is well", problems() == "")

    have = next(c for c in server.api("clients")["clients"] if c["name"] == "Tablet")
    server.api("clients/update", {"name": "Tablet", "data": {**have, "upstreams": ["8.8.8.8"]}})
    problems()
    have = next(c for c in server.api("clients")["clients"] if c["name"] == "Tablet")
    check("a DNS server set for one device is taken out", not have["upstreams"], have)

    print("A clock that is behind, and a profile that is gone")
    app.stop()
    file = app.state / "state.json"
    data, right = json.loads(file.read_text()), file.read_text()
    minute = (time.localtime().tm_hour * 60 + time.localtime().tm_min - 30) % 1440
    tablet = next(d for d in data["devices"] if d["name"] == "Tablet")
    tablet |= {"schedule": sorted([{"at": minute, "mode": "adguard-off"}, {"at": (minute + 120) % 1440, "mode": None}], key=lambda c: c["at"]),
               "since": int(time.time()) + 90_000, "mode": "study", "resume": "study"}  # by a clock that is a day behind
    file.write_text(json.dumps(data))
    app.start()
    time.sleep(FIRST_ROUND)
    now = app.call("/api/state")[1]
    kept = json.loads(file.read_text())["devices"]
    check("nothing scheduled happens by it", next(d for d in now["devices"] if d["name"] == "Tablet")["mode"] == "study"
          and next(d for d in kept if d["name"] == "Tablet")["since"] == tablet["since"], kept)
    app.stop()
    data = json.loads(right)
    data["schedule"] = [{"at": 60, "mode": "night"}, {"at": 300, "mode": None}]
    file.write_text(json.dumps(data))
    app.start()
    time.sleep(FIRST_ROUND)
    said = " ".join(app.call("/api/state")[1]["problems"])
    check("a scheduled profile that this version lacks is named", "no profile night" in said, said)
    check("also after another restart", "no profile night" in problems())
    app.stop()
    file.write_text(right)
    app.start()

    print("A child with a script")
    flood, turned_away = [], 0
    for i in range(60):
        s = socket.create_connection(("127.0.0.1", app.port), timeout=2, source_address=(f"127.0.1.{30 + i // 30}", 0))
        s.sendall(b"GET / HT")
        flood.append(s)
    time.sleep(1)
    for s in flood:
        s.settimeout(0.05)
        with contextlib.suppress(TimeoutError):
            turned_away += s.recv(1) == b""
    check("each address gets twenty connections", turned_away == 20, turned_away)
    check("the parent's page works meanwhile", app.call("/api/state")[0] == 200)
    check("and other devices reach it", app.call("/api/device", source=PHONE[1])[0] == 200)
    started = time.monotonic()
    held = flood[0]
    held.settimeout(5)
    with contextlib.suppress(OSError):
        while time.monotonic() < started + 90:
            held.sendall(b"T")  # a byte now and then keeps an idle limit from ending it
            time.sleep(1)
    check("and none is held longer than a minute", time.monotonic() - started < 65, time.monotonic() - started)
    for s in flood:
        s.close()

    print("Another PIN, set on the router")
    global PASSWORD
    was, old = PASSWORD, app.cookie
    PASSWORD = "161803"
    app.stop()
    app.start()
    check("logs everyone out", app.call("/api/state")[0] == 401)
    PASSWORD = was
    app.stop()
    app.start()
    app.cookie = old

    print("Changing the PIN in the app")
    change = lambda now, new, source="127.0.0.9": app.call("/api/password", {"password": now, "new": new}, source)
    login = lambda password: app.call("/api/login", {"password": password}, headers={"Cookie": ""})[0]
    check("not with a wrong one", change("wrong", "141421") == (400, {"error": "The PIN you use now is not that one"}))
    check("six digits, no more and no less", all(change(was, other)[0] == 400 for other in ("12345", "1234567", "12345a", "١٢٣٤٥٦", "123456\n", 123456, None)))
    check("so it is as before", app.call("/api/state")[0] == 200)
    app.state.chmod(0o500)
    refused = change(was, "141421")
    app.state.chmod(0o700)
    check("nor when it cannot be saved", refused[0] == 500 and "as before" in refused[1]["error"] and app.call("/api/state")[0] == 200, refused)
    check("six digits are right", change(was, "141421")[0] == 200)
    check("this device stays logged in", app.call("/api/state")[0] == 200 and app.cookie != old)
    mine, app.cookie = app.cookie, old
    check("the others are logged out", app.call("/api/state")[0] == 401)
    check("the old PIN is not valid", login(was) == 401)
    app.stop()
    app.start()
    check("the new one is, after a restart too", login("141421") == 200)
    app.cookie = mine
    check("nor is anyone logged out by that", app.call("/api/state")[0] == 200)
    for _ in range(8):
        change("a wrong guess", "141421", "127.0.1.98")
    check("guessing is stopped here too", change("141421", was, "127.0.1.98")[0] == 429)
    app.cookie = ""
    check("not without logging in", change("141421", "173205")[0] == 401)
    app.stop()
    app.command("forget-pin")
    app.start()
    check("`service adguard-profiles pin` brings the first one back", login("141421") == 401 and login(was) == 200)
    other_passwords(app)
    app.call("/api/devices/remove", {"mac": IPAD[0]})


def other_passwords(app: App) -> None:
    print("The passwords of AdGuard and of the router")
    shadow, adguard = app.run / "shadow", app.run / "adguard.yaml"
    shadow.write_text(f"root:{passwords.hashed('the router one')}:1:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n")
    adguard.write_text("http:\n  address: 0.0.0.0:3000\nusers:\n  - name: the-app\n    password: secret\nauth_attempts: 5\n")
    before = shadow.read_text(), adguard.read_text()
    same = lambda: (shadow.read_text(), adguard.read_text()) == before
    def other(of: object, typed: object, new: object) -> tuple[int, dict]:
        return app.call("/api/other-password", {"of": of, "password": typed, "new": new})
    for says, *what in (("no such password", "app", PASSWORD, "something new"), ("no such password", None, PASSWORD, "something new"), ("The PIN is not that one", "adguard", "000000", "something new"),
                        ("at least 6", "adguard", PASSWORD, "12345"), ("at least 8", "router", "the router one", "1234567"), ("at least 8", "router", "the router one", None),
                        ("at most 72", "router", "the router one", "é" * 37), ("cannot be typed", "router", "the router one", "line\nand line"), ("cannot be typed", "adguard", PASSWORD, "\ud800" * 8),
                        ("router's password is not that one. Nothing was changed", "router", PASSWORD, "something new"), ("is not that one", "router", "", "something new"), ("is not that one", "router", None, "something new")):
        status, said = other(*what)
        check(f"refused, and as it was: {says}, {what[0]}", status == 400 and says in said["error"] and same(), (status, said))
    (app.state / "ubus-refuses").touch()
    status, said = other("adguard", PASSWORD, "something new")
    (app.state / "ubus-refuses").unlink()
    check("nor when the router's side cannot be started", status == 502 and "Permission denied" in said["error"] and same(), (status, said))
    check("AdGuard may have six digits, as the app", other("adguard", PASSWORD, "314159")[0] == 200)
    kept = dict(re.findall(r"- name: (.*)\n +password: (.*)\n", adguard.read_text()))
    check("only the person's login is another", kept["the-app"] == "secret" and passwords.fits("314159", kept["admin"]) and adguard.read_text().endswith("auth_attempts: 5\n") and shadow.read_text() == before[0], adguard.read_text())
    check("the router's, with the one it has", other("router", "the router one", "with spaces \\ and ü")[0] == 200)
    now = shadow.read_text().splitlines()
    check("only root has another", passwords.fits("with spaces \\ and ü", now[0].split(":")[1]) and now[1] == before[0].splitlines()[1], now)
    check("the PIN is as before, and nobody is logged out", app.call("/api/state")[0] == 200 and app.call("/api/login", {"password": PASSWORD}, headers={"Cookie": ""})[0] == 200)
    said = app.call("/api/history")[1]
    check("both are in the history, without the passwords", all(text in json.dumps(said) for text in ("AdGuard's password", "The router's password")) and "314159" not in json.dumps(said) and "with spaces" not in json.dumps(said))
    cookie, app.cookie = app.cookie, ""
    check("not without logging in", other("adguard", PASSWORD, "something new")[0] == 401)
    app.cookie = cookie


def version(number: int, says: str) -> dict:
    return {"hash": f"{number:040x}", "number": number, "says": says, "at": 1798000000 + number * 40000}


def no_internet(app: App) -> None:
    """What is wrong in each case: lab/outside_test.py."""
    print("The router has no internet")
    app.stop()
    app.look = "1"
    app.start()
    said = until = None
    for until in range(40):
        time.sleep(.5)
        if (said := app.call("/api/state")[1]["problems"]) and said[0] == outside.NO_CABLE:
            break
    check("the page says why, before all else", said[:1] == [outside.NO_CABLE], (said, until))
    (app.net / "wan").mkdir()
    (app.net / "wan/carrier").write_text("1\n")
    time.sleep(11)
    said = app.call("/api/state")[1]["problems"]
    check("and with the cable in, it no longer says that", outside.NO_CABLE not in said, said)
    app.stop()
    app.look = "0"
    app.start()


def updates(app: App) -> dict:
    """The app's side of updating. lab/update_test.py tests the updater itself."""
    print("Updates")
    check("an app without the updater says so", app.call("/api/updates")[1] == {"updates": None}
          and app.call("/api/updates", {"do": "check"})[0] == 400)
    status = {"installed": version(57, "fix(app): keep the chosen time when a period moves"),
              "newer": [version(59, "feat(profiles): open the school's new site"), version(58, "docs: explain site lists")],
              "earlier": [version(n, f"feat: earlier change {n}") for n in (56, 55, 54)], "checked": int(time.time()) - 600,
              "doing": None, "web": "https://github.com/example/parental-controls", "problem": None,
              "result": {"ok": False, "text": "Version 58 did not start. The app is back on version 57.", "at": 1,
                         "log": "profiles.json: profile \"study\": there is no site list \"khanacadmy\" in sites/"}}
    (app.state / "status.json").write_text(json.dumps(status))
    check("needs a login", app.call("/api/updates", headers={"Cookie": ""})[0] == 401)
    check("the main page's data has the version", app.call("/api/state")[1]["installed"]["newer"] == 2)
    check("an unknown request is refused", app.call("/api/updates", {"do": "rm"})[0] == 400)
    check("a request is written for the updater", app.call("/api/updates", {"do": "to", "hash": "x", "more": 1})[1]["updates"]["busy"]
          and json.loads((app.run / "request").read_text()) == {"do": "to", "hash": "x"})
    check("and the updater is woken", (app.state / "ubus.log").read_text() == 'call service event {"type": "adguard-profiles.update", "data": {}}\n')
    check("one at a time", app.call("/api/updates", {"do": "check"})[0] == 409)
    os.utime(app.run / "request", (time.time() - 60,) * 2)
    now = app.call("/api/updates")[1]["updates"]
    check("a request that nobody takes is said, and can be made again", not now["busy"] and "does not answer" in now["problem"], now)
    (app.run / "request").unlink()
    (app.state / "ubus-refuses").touch()
    said = app.call("/api/updates", {"do": "check"})
    check("one that cannot be woken is said, and can be asked again", said[0] == 502 and "Permission denied" in said[1]["error"]
          and not (app.run / "request").exists(), said)
    (app.state / "ubus-refuses").unlink()
    (app.state / "status.json").write_text("")
    check("a damaged status file does no harm", app.call("/api/state")[1]["installed"] is None)
    (app.state / "status.json").write_text(json.dumps(status))
    return status


def router_shots(app: App, page: object, shot: object) -> None:
    page.click("#to-the-router")
    page.wait_for_selector("#router a")
    links = page.eval_on_selector_all("#router a", "all => all.map(a => a.href)")
    check("the page of the router has every address", links == [f"http://127.0.1.1:{app.port}/", f"http://127.0.1.1:{app.port}/",
          f"http://192.168.10.50:{app.port}/", f"http://127.0.0.1:{app.server.http_port}/", "http://127.0.0.1/"], links)
    shot("router")
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("router-small-dark")
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 390, "height": 844})
    page.select_option("#network", "192.168.74.0/24")
    shot("router-change")
    page.click("#sheet [data-close]")
    page.wait_for_selector("#sheet:not([open])", state="attached")
    page.wait_for_timeout(300)
    check("not now: it shows the one it has", page.input_value("#network") == "127.0.1.0/24" and not (app.run / "moved").exists())
    page.select_option("#network", "192.168.74.0/24")
    app.around(free=["192.168.73.0/24"])
    page.click("#move")
    page.wait_for_selector("#toast:has-text('not free any more')")
    page.click("#toast button")
    app.around()
    page.click("#move")
    page.wait_for_selector("#status.job:has-text('Changing the addresses')")
    page.wait_for_selector("#toast:has-text('The addresses are changed to 192.168.74.0/24')")
    check("the router is told to change", (app.run / "moved").read_text() == "192.168.74.0/24")
    page.click("#leave-router")
    app.around(clash=["127.0.1.20", "127.0.1.31", "127.0.1.32", "127.0.1.33"])
    page.wait_for_selector("#bell:not(:empty)", timeout=30000)
    page.click("#to-notices")
    page.wait_for_selector("#notices:has-text('Something else in your house has addresses like')", timeout=30000)
    shot("notices-clash")
    page.click("#to-clash")
    page.wait_for_selector("#router .warn")
    shot("router-clash")
    app.around()
    page.wait_for_selector("#router .warn", state="detached", timeout=30000)
    page.click("#leave-router")
    page.click("#leave-notices")  # where the way to it began
    page.wait_for_selector("#home:not([hidden])")


def wifi_shots(app: App, page: object, shot: object) -> None:
    said, ended = (lambda text, place=place: page.wait_for_selector(f"{place}:has-text(\"{text}\")", timeout=30000) for place in ("#router", "#toast"))
    at = lambda text: page.wait_for_selector(f"#status.job:has-text('{text}')", timeout=1500)  # soon after the tap
    page.click("#to-the-router")
    page.wait_for_selector("#measure")
    shot("wifi-not-yet")
    (app.run / "slow").write_text("")
    page.click("#measure")
    at("Listening on the Wi-Fi channels")
    page.wait_for_selector("#measure.busy:disabled")
    page.wait_for_timeout(1200)
    page.route("**/api/state", lambda route: route.abort())
    page.evaluate("dispatchEvent(new Event('offline'))")
    page.wait_for_timeout(2000)
    check("while the Wi-Fi pauses, it is still what the router is at, and no error", page.is_visible("#status.job") and not page.inner_text("#toast"), page.inner_text("#status"))
    shot("wifi-listening")
    page.unroute("**/api/state")
    page.wait_for_selector(".air", timeout=30000)
    ended("The router has listened")
    check("then the line is gone", not page.is_visible("#status"))
    (app.run / "slow").unlink()
    check("each radio has a graph and a suggestion", page.eval_on_selector_all("[data-channel]", "all => all.map(b => b.textContent)") == ["Use channel 11", "Use channel 149"],
          page.eval_on_selector_all("[data-channel]", "all => all.map(b => b.textContent)"))
    shot("wifi")
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("wifi-small-dark")
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 390, "height": 844})
    page.click("#all-channels")
    at("Changing the channel")
    ended("The channel is changed")
    said("Channel 149 is a good choice")
    said("Channel 11 is a good choice")
    page.select_option("[data-radio=radio0]", "6")
    said("I suggest channel 11")
    page.select_option("#way", label="By Wi-Fi: House, strong")
    page.wait_for_selector("#join")
    shot("wifi-join")
    page.fill("#way-password", "short")
    page.click("#join .main")
    page.wait_for_selector("#way-error:has-text('8 to 63')")
    (app.run / "wrong-password").write_text("")
    page.fill("#way-password", "not this one")
    page.click("#join .main")
    at("Trying the other way")
    ended("did not let this router in")
    said("did not let this router in")
    shot("wifi-refused")
    (app.run / "wrong-password").unlink()
    page.select_option("#way", label="By Wi-Fi: House, strong")
    page.fill("#way-password", "the right one")
    page.click("#join .main")
    ended("The internet now comes by the Wi-Fi House")
    said("It is joined to the router in front")
    shot("wifi-joined")
    check("no password of the Wi-Fi is told to the page", "the right one" not in json.dumps(app.call("/api/state")[1]))
    page.select_option("#way", "cable")
    page.click("#by-cable")
    ended("The internet now comes by cable")
    page.click("#leave-router")


def notice_shots(app: App, page: object, shot: object) -> None:
    """When these are true: lab/signs_test.py."""
    page.route("**/api/state", lambda route: route.fulfill(json=app.call("/api/state")[1] | {"problems": [signs.SLOW.format(100), signs.OUT.format(4, "19:40")],
                                                           "router": app.call("/api/state")[1]["router"] | {"crowded": ["2g", "5g"]}}))
    page.wait_for_selector("#bell:has-text('3')", timeout=30000)
    page.click("#to-notices")
    page.wait_for_selector("#to-air")
    check("bad signs are notifications", "only 100 Mbit/s" in page.inner_text(".notice") and "slow on 2.4 GHz and 5 GHz" in page.inner_text("#notices"), page.inner_text("#notices"))
    shot("notices-signs")
    page.click("#to-air")
    page.unroute("**/api/state")
    page.wait_for_selector("#router:not([hidden])")
    page.wait_for_selector("#toast:has-text('The router has listened')", timeout=30000)
    page.click("#leave-router")
    page.click("#leave-notices")


def password_shots(page: object, shot: object) -> None:
    page.click("#to-the-router")
    page.click('[data-key=app]')
    fields = ("#old-password", "#new-password", "#same-password")

    def attempt(*values: str) -> None:
        for field, value in zip(fields, values, strict=True):
            page.fill(field, value)
        page.click("#passwords .main")

    for values, text in (((PASSWORD, "12345", "12345"), "needs 6 digits"), ((PASSWORD, "141421", "141422"), "not the same"),
                         (("000000", "141421", "141421"), "not that one")):
        attempt(*values)
        page.wait_for_selector(f"#password-error:has-text('{text}')")
    shot("phone-password")
    attempt(PASSWORD, "141421", "141421")
    page.wait_for_selector("#toast:has-text('PIN changed')")
    check("the page goes on after a new PIN", page.evaluate("fetch('/api/state').then(r => r.status)") == 200)
    page.click('[data-key=app]')
    attempt("141421", PASSWORD, PASSWORD)
    page.wait_for_selector("dialog:not([open])", state="attached")
    for of, now, text in (("adguard", PASSWORD, "AdGuard's password changed"), ("router", "with spaces \\ and ü", "The router's password changed")):
        page.click(f"[data-key={of}]")
        attempt("000000", "another one", "another one")
        page.wait_for_selector("#password-error:has-text('not that one')")
        shot(f"phone-password-{of}")
        attempt(now, "another one", "another one")
        page.wait_for_selector(f'#toast:has-text("{text}")')
        page.wait_for_selector("dialog:not([open])", state="attached")
    page.click("#leave-router")


def bell_shots(app: App, page: object, shot: object) -> None:
    print("Notifications, in a browser")
    said = []
    page.route("**/api/state", lambda route: route.fulfill(json=app.call("/api/state")[1] | {"problems": said}))
    page.wait_for_selector("#bell:empty", state="attached", timeout=15000)
    check("without one the bell has no number", not page.is_visible("#bell"))
    said += [outside.NO_CABLE, server_app.PROTECTION_OFF, "A device is called <b>x</b>"]
    page.wait_for_selector("#bell:has-text('3')", timeout=15000)
    check("the bell has their number, and the main page not their text", outside.NO_CABLE not in page.inner_text("#home") and page.get_attribute("#to-notices", "aria-label") == "Notifications: 3")
    for width in (320, 360, 375, 390, 412):
        page.set_viewport_size({"width": width, "height": 844})
        check(f"at {width} px the title stays clear of the buttons", page.evaluate("""() => { const text = document.createRange();
            text.selectNodeContents(document.querySelector("#home h1"));
            const a = text.getBoundingClientRect(), b = document.getElementById("to-notices").getBoundingClientRect();
            return (a.right <= b.left || a.bottom <= b.top) && document.documentElement.scrollWidth <= innerWidth }"""))
        if width in (320, 360):
            shot(f"home-bell-{width}")
    page.set_viewport_size({"width": 390, "height": 844})
    shot("home-bell")
    page.emulate_media(color_scheme="dark")
    shot("home-bell-dark")
    page.emulate_media(color_scheme="light")
    page.click("#to-notices")
    page.wait_for_selector(".notice")
    check("its page has them, the most urgent first, as text", page.locator(".notice").all_inner_texts() == said, page.locator(".notice").all_inner_texts())
    shot("notices")
    said.clear()
    page.wait_for_selector("#notices:has-text('Nothing needs your attention')", timeout=15000)
    shot("notices-none")
    page.unroute("**/api/state")
    page.click("#leave-notices")
    page.wait_for_selector("#home:not([hidden])")


def lost_shots(page: object, shot: object) -> None:
    """The app cannot be reached for a while: every page says so, and goes on by itself."""
    print("Out of reach, in a browser")
    page.click(".device .name")
    page.wait_for_selector("#one-when")
    page.route("**/api/state", lambda route: route.abort())
    page.evaluate("dispatchEvent(new Event('offline'))")
    page.wait_for_selector("#status:has-text('Looking for the app')", timeout=3000)
    page.wait_for_selector("#status:has-text('Is this device on the home Wi-Fi?')", timeout=20000)
    page.evaluate("scrollTo(0, 300)")
    box = page.locator("#status").bounding_box()
    check("a page that cannot reach the app says so, also when it is scrolled", box and 0 <= box["y"] < 60, box)
    page.evaluate("scrollTo(0, 0)")
    shot("one-lost")
    page.click("#leave-one")
    page.wait_for_selector("#home:not([hidden])")
    check("and so does the next page", page.is_visible("#status"))
    shot("home-lost")
    page.unroute("**/api/state")
    page.wait_for_selector("#status:empty", state="attached", timeout=5000)
    check("when the app is back, it stops", not page.is_visible("#status"))


def online_shots(app: App, folder: Path, page: object, shot: object) -> None:
    """The internet's switches, and the page of what a device did, from numbers that are made up."""
    print("The internet and what a device did, in a browser")
    said = lambda text: page.wait_for_selector(f"#toast:has-text('{text}')")
    laptop = next(d for d in app.call("/api/state")[1]["devices"] if d["name"] == "Family laptop")["mac"]
    card = f".device:has([data-net='{laptop}'])"
    page.route("**/api/modes", lambda route: (page.wait_for_timeout(1000), route.continue_()))
    page.click(f"{card} [data-net]")
    page.wait_for_selector(f"{card} [data-net].busy[aria-checked=false]")
    page.wait_for_timeout(300)
    colours = page.evaluate("[...document.querySelectorAll('.device')].map(c => [c.querySelector('[data-net]').getAttribute('aria-checked'), getComputedStyle(c).backgroundColor])")
    check("a card has the colour of its internet, before the answer is there", len({c for _, c in colours}) == 2 and len({tuple(c) for c in colours}) == 2, colours)
    said("Family laptop: Internet off")
    page.unroute("**/api/modes")
    page.locator(card).scroll_into_view_if_needed()
    shot("home-offline")
    check("the card says it, and all together that one is off", "Off" in page.inner_text(f"{card} [data-net]") and "Off for 1 of 3" in page.inner_text("#net-all"), page.inner_text("#net-all"))
    page.click("#toast button:has-text('Undo')")
    page.wait_for_selector(f"{card} [data-net][aria-checked=true]")
    page.click(f"{card} .name")
    page.click("#tab-internet")
    page.wait_for_selector(".state[data-is=on]")
    page.click("#one-when")
    check("its timer is off for a while, then on", "Internet off for a while" in page.inner_text("#sheet"), page.inner_text("#sheet"))
    page.click("[data-m='60']")
    shot("one-internet-timer")
    page.click("[data-way=on]")
    check("or on for a while, then off", "Internet on for a while" in page.inner_text("#sheet"))
    page.click("[data-way=off]")
    page.click("#start")
    page.wait_for_selector(".state[data-is=off]:has-text('then on')")
    page.click("#plan-internet")
    page.click("#more")
    check("the first period is a night without internet", page.input_value("#paint") == "off" and "10:00 PM to 7:00 AM" in page.inner_text(".zone-edit h3"))
    shot("one-internet-plan")
    page.click("#save-plan")
    page.wait_for_selector("#sheet:not([open])", state="attached")
    page.evaluate("document.getElementById('toast').innerHTML = ''; scrollTo(0, 0)")
    shot("one-internet-off")
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("one-internet-small-dark")
    page.set_viewport_size({"width": 390, "height": 844})
    page.emulate_media(color_scheme="light")
    page.go_back()
    nets = lambda: {d["name"]: (d["internet"]["mode"], d["internet"]["until"]) for d in app.call("/api/state")[1]["devices"]}
    page.click("#net-all")
    page.wait_for_selector("#sheet:has-text('Internet off for all your devices?')")
    check("with one off, all together asks before it cuts off the others, and says which", "Off already: Family laptop" in page.inner_text("#sheet")
          and "Family laptop" not in page.inner_text("#sheet .warn"), page.inner_text("#sheet"))
    before = nets()
    page.click("#sheet .actions [data-close]")
    check("Cancel leaves all as it was", nets() == before, nets())
    app.call("/api/modes", {"track": "internet", "changes": [{"mac": laptop, "mode": "off"}]})
    page.reload()
    page.click("#net-all")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("all-offline-small")
    page.set_viewport_size({"width": 390, "height": 844})
    shot("all-offline")
    page.click("[data-off='30']")
    said("All your devices: Internet off until")
    now = nets()
    check("a time for all does not turn on one that was off for good", now.pop("Family laptop") == ("off", None) and all(m == "off" and u for m, u in now.values()), nets())
    page.click("#net-all")
    said("Internet on")
    page.click("#net-all")
    page.wait_for_selector("#sheet .warn:has-text('Family laptop')")
    page.click("[data-off='']")
    said("All your devices: Internet off")
    check("without a time all stay off", set(nets().values()) == {("off", None)}, nets())
    page.click("#name-all")
    page.click("#tab-internet")
    page.click("#one .box .toggle >> nth=0")
    page.wait_for_selector("#one .box .toggle[aria-checked=true]:not(.busy)")
    page.go_back()
    page.click("#net-all")
    page.click("[data-all-on]")
    said("All your devices: Internet on")
    check("or all go on from there", {m for m, _ in nets().values()} == {"on"}, nets())
    page.click("#net-all")
    page.click("[data-off='30']")
    said("All your devices: Internet off until")
    page.click("#name-all")
    page.click("#tab-internet")
    check("each device has a row", page.locator("#one .box .toggle[aria-checked=false]").count() == 3)
    page.evaluate("document.getElementById('toast').innerHTML = ''")
    shot("all-internet")
    page.click("#one-net-all")
    page.wait_for_selector("#one-net-all[aria-checked=true]")

    # Two weeks of an evening's use, as the app would have it in its file.
    app.stop()
    file = app.run / "traffic.json"
    data = json.loads(file.read_text())
    now = int(time.time())
    data["since"] = now - 9 * 86400
    for (mac, _), size in ((IPAD, 1.0), (LAPTOP, 3.0)):
        rings = {name: [now // step, *([0] * count for _ in range(kinds))] for name, (step, count, kinds) in activity.TIERS.items()}
        for name, (step, count, kinds) in activity.TIERS.items():
            for back in range(count):
                at = now // step - back
                hour = time.localtime(at * step).tm_hour
                busy = (at * 7919 % 13) / 13 * (3 if 15 <= hour < 22 else .3 if hour > 6 else .02) * size
                if at * step > data["since"]:
                    spent = step if back else now % step  # of the one that is running
                    values = [busy * 250_000 * spent, busy * 20_000 * spent, busy * spent / 9, busy * spent / 60][:kinds]
                    for row, value in enumerate(values):
                        rings[name][1 + row][at % count] = int(value)
        data["rings"][mac] = rings
    file.write_text(json.dumps(data))
    app.start()
    time.sleep(FIRST_ROUND)
    for name in (SCHOOL, GAME, GAME, AD, "video.example"):
        for source in (IPAD[1], LAPTOP[1], PHONE[1], "127.0.1.14"):
            answer(app.server, name, source)
    page.route("**/api/traffic*", lambda route: (page.wait_for_timeout(700), route.continue_()))
    page.click("#tab-activity")
    page.wait_for_selector("#graph .wait")
    shot("activity-loading")
    page.wait_for_selector(".graph path.down.fill")
    page.unroute_all(behavior="ignoreErrors")  # the page asks again now and then
    page.wait_for_selector("#lines li")
    shot("all-activity")
    page.screenshot(path=folder / "all-activity-full.png", full_page=True)
    page.locator("#users .line", has_text="Family laptop").click()
    page.wait_for_selector("#one h1:has-text('Family laptop')")
    page.wait_for_selector(".graph path.down.fill")
    page.wait_for_selector("#lines li")
    shown = lambda: page.evaluate("[act_.view.from, act_.view.to]")
    long = lambda: shown()[1] - shown()[0]
    says = lambda: page.inner_text("#graph-says")
    check("six hours at first, up to now", abs(long() - 21600) < 2 and page.locator("#to-now").is_hidden(), shown())
    page.click("[data-range='1209600']")
    page.wait_for_timeout(200)
    check("two weeks, and since when it counts", abs(long() - 14 * 86400) < 2 and "Counted since" in says(), says())
    shot("one-activity-weeks")
    page.click("[data-range='3600']")
    page.wait_for_timeout(200)
    check("an hour, minute by minute", "1 minute" in says(), says())
    page.click("[data-range='86400']")
    page.wait_for_timeout(200)
    box = page.locator(".graph").bounding_box()
    middle = box["y"] + 100
    touch = page.context.new_cdp_session(page)

    def fingers(*steps: list[float]) -> None:
        """One or two fingers, at these places across the graph."""
        for i, step in enumerate(steps):
            touch.send("Input.dispatchTouchEvent", {"type": "touchMove" if i else "touchStart", "touchPoints": [
                {"x": box["x"] + x * box["width"], "y": middle, "id": n} for n, x in enumerate(step)]})
        touch.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
        page.wait_for_timeout(200)

    before = shown()
    fingers([.2], [.4], [.7])
    check("a finger drags it into the past", abs(before[0] - shown()[0] - 43200) < 2500 and abs(long() - 86400) < 2, (before, shown()))
    check("and a button leads back", page.locator("#to-now").is_visible())
    fingers([.4, .6], [.3, .7], [.2, .8])
    check("two fingers zoom in", 86400 / 3.4 < long() < 86400 / 2.6, long())
    fingers([.5])
    check("without a frame around it", page.evaluate("getComputedStyle(document.querySelector('.graph')).outlineStyle") == "none")
    check("a tap reads one moment", "Now" not in page.inner_text("#read") and page.locator(".graph .mark").count() == 1, page.inner_text("#read"))
    shot("one-activity-read")
    page.click("#to-now")
    page.wait_for_timeout(200)
    check("back at now", page.locator("#to-now").is_hidden())
    page.focus(".graph")
    page.keyboard.press("-")
    page.keyboard.press("ArrowLeft")
    page.wait_for_timeout(200)
    check("keys zoom and read as well", long() > 86400 / 3 and page.locator(".graph .mark").count() == 1)
    page.click("#numbers summary")
    page.wait_for_selector("#numbers tbody tr:nth-child(6)")
    check("the same as a table", True)
    page.click("#numbers summary")
    page.click("[data-only='1']")
    page.wait_for_selector("#lines li")
    check("only what was blocked", page.locator("#lines li").count() == page.locator("#lines .why").count(), page.inner_text("#lines"))
    page.click("[data-range='86400']")
    page.evaluate("scrollTo(0, 0)")
    shot("one-activity")
    page.screenshot(path=folder / "one-activity-full.png", full_page=True)
    line = lambda site: {"at": 1, "site": site, "why": "", "times": 1, "who": "x", "ip": "", "safe": False}
    held = []
    page.route("**/api/lookups*", lambda route: held.append(route) if "older=T" in route.request.url else route.fulfill(
        json={"lines": [line("new.example")], "older": "T", "until": 1}))
    page.evaluate("loadLog(false)")
    page.wait_for_selector("#lines:has-text('new.example')")
    page.click("#more-lines")
    page.wait_for_timeout(200)
    page.evaluate("loadLog(false)")
    page.wait_for_timeout(200)
    held[0].fulfill(json={"lines": [line("old.example")], "older": "", "until": None})
    page.wait_for_timeout(200)
    check("an answer that is overtaken is left out", page.locator("#lines li").count() == 1 and page.locator("#more-lines").count() == 1, page.inner_text("#lines"))
    page.unroute_all(behavior="ignoreErrors")
    page.route("**/api/lookups*", lambda route: route.fulfill(status=502, json={"error": "AdGuard is not answering"}))
    page.click("[data-only='']")
    page.wait_for_selector("#lines:has-text('AdGuard is not answering')")
    page.unroute_all(behavior="ignoreErrors")
    page.click("#lines button:has-text('Try again')")
    page.wait_for_selector("#lines li")
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 320, "height": 640})
    page.wait_for_timeout(300)
    shot("one-activity-small-dark")
    page.evaluate("document.getElementById('log').scrollIntoView()")
    shot("one-log-small-dark")
    small = [b.evaluate("e => e.getBoundingClientRect().height") for b in page.locator("#one button:visible").all()]
    check("its buttons are at least 44 px high", min(small) >= 44, small)
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 1280, "height": 860})
    page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(300)
    shot("one-activity-computer")
    wide = page.locator(".graph").bounding_box()
    page.mouse.move(wide["x"] + wide["width"] / 2, wide["y"] + 90)
    before = long()
    page.mouse.wheel(0, -400)
    page.wait_for_timeout(200)
    check("the wheel zooms, and pointing reads", long() < before and page.locator(".graph .mark").count() == 1, (before, long()))
    page.set_viewport_size({"width": 390, "height": 844})
    page.go_back()  # to all the devices
    page.wait_for_selector("#one h1:has-text('All your devices')")
    page.go_back()
    page.wait_for_selector("#home:not([hidden])")
    page.click("#name-others")
    page.click("#tab-activity")
    page.wait_for_selector("#lines li:has-text('Chromebook')")
    shot("others-activity")
    page.go_back()
    page.wait_for_selector("#home:not([hidden])")


def update_shots(app: App, status: dict, page: object, shot: object) -> None:
    file, request = app.state / "status.json", app.run / "request"
    page.goto(f"http://127.0.0.1:{app.port}/")
    page.wait_for_selector("#about:has-text('Version 57. Update available')")
    page.locator("#about").scroll_into_view_if_needed()
    shot("phone-footer")
    password_shots(page, shot)
    app.call("/api/login", {"password": PASSWORD})  # that logged everyone else out
    file.write_text(json.dumps(status | {"newer": []}))
    page.route("**/api/updates", lambda route: (file.write_text(json.dumps(status)), route.continue_())
               if route.request.method == "POST" else route.continue_())
    page.click("#about")
    page.wait_for_selector(".main[data-to]:enabled")
    check("opening it looks for newer versions", page.locator("#sheet h3").first.inner_text() == "2 newer versions")
    page.unroute("**/api/updates")
    shot("phone-about")
    page.locator(".rows [data-back]").last.scroll_into_view_if_needed()
    page.locator("[data-back]").first.click()
    shot("phone-about-back")
    check("going back needs a second tap", not request.exists())
    page.click(".main[data-to]")
    page.wait_for_selector("#sheet .wait")
    check("the button asks for the newest", json.loads(request.read_text())["hash"] == status["newer"][0]["hash"])
    file.write_text(json.dumps(status | {"doing": {"number": 59, "since": time.time()}}))
    request.unlink()
    page.wait_for_selector("#sheet .wait:has-text('Installing version 59')")
    shot("phone-about-busy")
    app.stop()
    file.write_text(json.dumps(status | {"installed": status["newer"][0], "newer": [], "earlier": [status["installed"], *status["earlier"]],
                                         "result": {"ok": True, "text": "Updated to version 59.", "log": "", "at": 2}}))
    page.wait_for_timeout(1500)
    app.start()
    page.wait_for_selector("#toast:has-text('Updated to version 59')", timeout=15000)
    page.wait_for_selector("#about:has-text('Version 59')")
    check("the page reloads by itself after an update", page.locator("#loading").is_hidden())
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
    app.call("/api/devices/put", {"mac": LAPTOP[0], "name": "Old laptop", "mode": "adguard"})
    use_profiles(app, OTHER_PROFILES)
    state = app.call("/api/state")[1]
    check("the app shows them", [p["id"] for p in state["profiles"]] == ["homework", "teen", "strict", "night"], state)
    check("a device whose profile is gone gets the default", {d["mode"] for d in state["devices"]} == {"homework"}, state["devices"])
    names = (SCHOOL, "iew.com", "en.wikipedia.org", GAME, "discord.com", "tiktok.com", "reddit.com", AD, "www.google.com")
    mac, ip = LAPTOP
    b, o = "blocked", "open"
    for profile, want in {"homework": (b, o, o, b, b, b, b, b, b), "teen": (o, o, o, o, b, b, b, b, o),
                          "strict": (o, o, o, o, b, b, b, b, "safe"), "night": (b,) * 9}.items():
        app.call("/api/modes", {"changes": [{"mac": mac, "mode": profile}]})
        got = tuple(answer(server, name, ip) for name in names)
        check(f"the laptop: {profile}", got == want, dict(zip(names, got, strict=True)))
    rules = server.api("filtering/status")["user_rules"]
    server.api("filtering/set_rules", {"rules": [*rules, "@@||discord.com^", "@@||reddit.com^"]})
    app.call("/api/modes", {"changes": [{"mac": mac, "mode": "teen"}]})
    until = time.monotonic() + 5
    while answer(server, "reddit.com", ip) != o and time.monotonic() < until:
        time.sleep(0.1)
    got = [answer(server, name, ip) for name in ("reddit.com", "discord.com", "mask.icloud.com")]
    check("an allow rule does not open what a profile blocks", got == [o, b, b], got)
    server.api("filtering/set_rules", {"rules": rules})
    app.call("/api/modes", {"changes": [{"mac": mac, "mode": "night"}]})
    tags = {c["name"]: c["tags"] for c in server.api("clients")["clients"]}
    changed = json.loads(json.dumps(OTHER_PROFILES))
    changed["profiles"].insert(1, changed["profiles"].pop())  # another order
    changed["profiles"][0]["only"][1] = "google-search"
    changed["profiles"][2]["block_services"] = ["nonsense"]
    use_profiles(app, changed)
    check("an edited list works after a restart",
          (answer(server, "www.google.com", PHONE[1]), answer(server, "iew.com", PHONE[1])) == ("safe", b))
    check("each profile keeps its tag", tags == {c["name"]: c["tags"] for c in server.api("clients")["clients"]}, tags)
    check("a service AdGuard does not know is reported", "nonsense" in str(app.call("/api/state")[1]["problems"]))
    app.profiles.write_text('{"default": "homework", "profiles": [}')
    app.stop()
    failed = subprocess.run(["/usr/bin/python3", "-B", str(APP), "check"], check=False, env=app.env(),
                            capture_output=True, text=True)
    check("a broken file is refused with its place", failed.returncode == 1 and "line 1 column" in failed.stderr, failed.stderr)
    use_profiles(app, OTHER_PROFILES)


LAYER = {"lists": True, "services": True, "adult": None, "malware": None, "safe_search": None}
NO_LAYER = dict.fromkeys(LAYER, False)


def settled(server: agh.TestAGH, ip: str, **want: str) -> tuple[bool, dict]:
    """Whether the device gets these answers, once AdGuard has loaded its rules. A name's dots are written as _."""
    until = time.monotonic() + 5
    while (got := {n: answer(server, n.replace("_", "."), ip) for n in want}) != want and time.monotonic() < until:
        time.sleep(0.1)
    return got == want, got


def own_library(server: agh.TestAGH, app: App) -> dict:
    """Profiles and services that a person makes in the app. Returns the file with all of them."""
    print("Profiles and services of one's own")
    b, o = "blocked", "open"
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "adguard"}]})
    app.call("/api/devices/put", {"mac": IPAD[0], "name": "Blue iPad", "mode": "adguard"})
    file = app.state / "state.json"

    def library() -> dict:
        return app.call("/api/library")[1]

    def service(kind: str, name: str, *domains: str, key: str | None = None) -> tuple[int, dict]:
        return app.call("/api/library/service", {"kind": kind, "id": key, "name": name, "domains": domains})

    def profile(name: str, only: list | None = None, blocks: tuple = (), adguard: tuple = (), layer: dict = LAYER, key: str | None = None) -> tuple[int, dict]:
        return app.call("/api/library/profile", {"id": key, "name": name, "says": "", "color": "#2f6fdb", "picture": "kite", "only": only,
                                                 "blocks": blocks, "block_services": adguard, "layer": layer})

    def find(kind: str, name: str) -> dict:
        return next(x for x in library()[kind] if x["name"] == name)

    def switch(mode: str, mac: str = IPAD[0]) -> int:
        return app.call("/api/modes", {"changes": [{"mac": mac, "mode": mode}]})[0]

    house = server.api("blocked_services/get")
    first = library()
    check("the built-in ones are there and not one's own", not any(x["own"] for k in ("profiles", "allowed", "blocked") for x in first[k])
          and len(first["allowed"]) == 8 and find("allowed", "Khan Academy")["users"] == ["Study"], first["allowed"])
    check("AdGuard's services come with their sections", {"reddit", "tiktok"} <= {s["id"] for s in first["adguard"]}
          and all(s["group"] for s in first["adguard"]) and first["house"], first["adguard"][:3])
    check("not without logging in", app.call("/api/library", headers={"Cookie": ""})[0] == 401
          and app.call("/api/library/file", headers={"Cookie": ""})[0] == 401
          and app.call("/api/library/service", {"kind": "allowed", "name": "x", "domains": ["x.example"]}, headers={"Cookie": ""})[0] == 401)

    read = app.call("/api/library/read", {"text": "\ufeffSchool.example\r\nhttps://files.example/\n\n# a note\n*.cdn.example # why\n||ads.example^\n"
                                                  "a.example/page\ncom\nco.uk\n1.2.3.4\nschool.example\nx y.example"})[1]
    check("a list is read, however it is written", read["domains"] == ["school.example", "files.example", "cdn.example", "ads.example"], read)
    check("what is no address is named with its line", [w.partition(",")[0] for w in read["wrong"]] == ["Line 7", "Line 8", "Line 9", "Line 10", "Line 12"]
          and "a.example" in read["wrong"][0], read["wrong"])

    status, now = service("allowed", "My school", "school.example", "www.school.example", "cdn.example")
    check("a service is made", status == 200 and find("allowed", "My school")["own"], now)
    for what, answer_ in (("a name twice", service("allowed", "my SCHOOL", "b.example")), ("a built-in name", service("allowed", "Wikipedia", "b.example")),
                          ("no name", service("allowed", " ", "b.example")), ("no address", service("allowed", "Empty")),
                          ("a wrong address", service("allowed", "Bad", "com")), ("another kind", service("party", "Bad", "b.example")),
                          ("a built-in one to change", service("allowed", "Khan", "b.example", key="khanacademy")),
                          ("one that is gone", service("allowed", "Khan", "b.example", key="own-00000000"))):
        check(f"refused: {what}", answer_[0] == 400 and "fit together" not in answer_[1]["error"], answer_)
    service("blocked", "Card games", GAME)
    school, games = find("allowed", "My school")["id"], find("blocked", "Card games")["id"]

    names = {"school_example": o, "cdn_example": o, "en_wikipedia_org": o, "games_example": b, "ads_doubleclick_net": b, "reddit_com": b, "discord_com": b, "www_google_com": b}
    status, now = profile("Homework", [school, "wikipedia"])
    check("a profile is made", status == 200 and now["state"]["profiles"][-1]["says"] == "Only 2 services open.", now)
    homework = find("profiles", "Homework")["id"]
    switch(homework)
    check("only its services open", *settled(server, IPAD[1], **names))
    profile("Relaxed", None, (games,), ("discord",))
    relaxed = find("profiles", "Relaxed")["id"]
    switch(relaxed)
    check("everything opens but what it and AdGuard block", *settled(server, IPAD[1], **names | {"other_example": o, "www_google_com": "safe"}))
    profile("Relaxed", None, (games,), ("discord",), LAYER | {"services": False, "safe_search": False}, key=relaxed)
    check("without AdGuard's blocked services and safe search, its own still count",
          *settled(server, IPAD[1], reddit_com=o, discord_com=b, games_example=b, www_google_com=o, ads_doubleclick_net=b))
    profile("Relaxed", None, (games,), ("discord",), NO_LAYER, key=relaxed)
    check("without AdGuard's layer its own still count",
          *settled(server, IPAD[1], reddit_com=o, discord_com=b, games_example=b, www_google_com=o, ads_doubleclick_net=o, cloak_allowed_example=o))
    profile("Relaxed", [school, "google-search"], (games,), ("discord",), NO_LAYER, key=relaxed)
    check("also when everything else is blocked",
          *settled(server, IPAD[1], school_example=o, reddit_com=b, discord_com=b, games_example=b, www_google_com=o, google_com=o, other_example=b))
    profile("Relaxed", None, (), (), NO_LAYER, key=relaxed)
    check("with nothing of its own it is as AdGuard off", *settled(server, IPAD[1], reddit_com=o, games_example=o, ads_doubleclick_net=o))
    expect(server, "another device meanwhile", LAPTOP[1], "adguard")

    service("blocked", "Card games", GAME, "school.example", key=games)
    profile("Homework", [school, "wikipedia"], (games,), key=homework)
    switch(homework)
    check("what is both allowed and blocked is blocked", *settled(server, IPAD[1], school_example=b, cdn_example=o, en_wikipedia_org=o))
    draft = {"id": homework, "only": [school, "khanacademy"], "blocks": [games], "block_services": ["amazon"], "layer": LAYER}
    found = app.call("/api/library/clashes", draft)[1]["clashes"]
    check("and the page is told of it", {(c["service"], c["by"], len(c["domains"]), c["all"]) for c in found}
          == {("My school", "Card games", 2, False), ("Khan Academy", "Amazon", 3, False)}, found)
    server.api("blocked_services/update", {"ids": ["reddit", "amazon"], "schedule": {"time_zone": "UTC"}}, "PUT")
    draft |= {"blocks": [], "block_services": []}
    check("also of what AdGuard blocks for every device", [c["by"] for c in app.call("/api/library/clashes", draft)[1]["clashes"]] == ["Amazon"])
    check("unless the profile leaves that out", app.call("/api/library/clashes", draft | {"layer": LAYER | {"services": False}})[1]["clashes"] == [])
    server.api("blocked_services/update", house, "PUT")

    service("allowed", "My school", "new.example", key=school)
    check("a changed service changes the profile that uses it", *settled(server, IPAD[1], new_example=o, cdn_example=b))
    check("which it names", find("allowed", "My school")["users"] == ["Homework"] and find("profiles", "Homework")["users"] == ["Blue iPad"])
    for what, answer_ in (("a profile's name twice", profile("HOMEWORK")), ("a built-in profile to change", profile("Mine", key="study")),
                          ("a service that is not there", profile("Mine", ["own-00000000"])), ("a service AdGuard lacks", profile("Mine", None, (), ("nonsense",))),
                          ("a name that is too long", profile("x" * 25)),
                          ("deleting a service in use", app.call("/api/library/remove", {"kind": "allowed", "id": school})),
                          ("deleting a built-in one", app.call("/api/library/remove", {"kind": "profiles", "id": "study", "instead": "adguard"})),
                          ("deleting a profile in use", app.call("/api/library/remove", {"kind": "profiles", "id": homework})),
                          ("putting a deleted one in its place", app.call("/api/library/remove", {"kind": "profiles", "id": homework, "instead": homework}))):
        check(f"refused: {what}", answer_[0] == 400 and "fit together" not in answer_[1]["error"], answer_)
    check("and nothing changed", *settled(server, IPAD[1], new_example=o, cdn_example=b))

    app.stop()
    app.start()
    check("all of it is there after a restart", {x["name"] for x in library()["profiles"] if x["own"]} == {"Homework", "Relaxed"})
    saved = app.call("/api/library/file")[1]
    kept = json.loads(file.read_text())

    # A version without Wikipedia: here, the one before with another built-in service in its place
    app.stop()
    old = json.loads(json.dumps(kept).replace('"wikipedia"', '"encyclopedia"'))
    old["kept"]["allowed"][0]["domains"].append("onlythere.example")
    file.write_text(json.dumps(old))
    app.start()
    time.sleep(FIRST_ROUND)
    mine = find("allowed", "Wikipedia 2")
    check("a built-in service that an update removes becomes one's own", mine["own"] and "onlythere.example" in mine["domains"]
          and mine["users"] == ["Homework"], mine)
    check("and that is said", "no longer built in" in " ".join(app.call("/api/state")[1]["problems"]), app.call("/api/state")[1]["problems"])
    check("the profile still opens it", *settled(server, IPAD[1], onlythere_example=o, en_wikipedia_org=o, new_example=o))
    app.stop()
    file.write_text(json.dumps(kept))
    app.start()

    plan = [{"at": 60, "mode": homework}, {"at": 300, "mode": relaxed}, {"at": 600, "mode": None}]
    app.call("/api/schedule", {"mac": "all", "changes": plan})
    app.call("/api/modes", {"changes": [{"mac": IPAD[0], "mode": relaxed, "minutes": 60, "then": homework}]})
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": homework}]})
    check("where a profile is used is said", find("profiles", "Homework")["users"] == ["Blue iPad", "Everything else", "House schedule"], find("profiles", "Homework"))
    now = app.call("/api/library/remove", {"kind": "profiles", "id": homework, "instead": relaxed})[1]["state"]
    check("another takes a deleted profile's place everywhere", now["schedule"] == [{"at": 60, "mode": relaxed}, {"at": 600, "mode": None}]
          and (now["others"]["mode"], now["devices"][0]["mode"], now["devices"][0]["until"], now["devices"][0]["then"]) == (relaxed, relaxed, None, None), now)
    app.call("/api/schedule", {"mac": "all", "changes": []})
    for mac in (IPAD[0], "others"):
        switch("adguard", mac)
    app.call("/api/library/remove", {"kind": "profiles", "id": relaxed})
    for kind, key in (("allowed", school), ("blocked", games)):
        app.call("/api/library/remove", {"kind": kind, "id": key})
    check("everything of one's own can be deleted", not any(x["own"] for k in ("profiles", "allowed", "blocked") for x in library()[k]))
    check("and leaves no rule", server.api("filtering/status")["user_rules"].count("@@*$ctag=user_regular") == 0)

    for what, bad in (("another file", {"a": 1}), ("a list", [1]), ("half a file", {"adguard-profiles": 1, "profiles": []}),
                      ("an id of a built-in one", saved | {"allowed": [saved["allowed"][0] | {"id": "study"}]}),
                      ("a wrong address in it", saved | {"allowed": [saved["allowed"][0] | {"domains": ["com"]}]}),
                      ("a service missing", saved | {"allowed": []})):
        said = app.call("/api/library/restore", {"file": bad})
        check(f"refused: {what}", said[0] == 400 and not any(x["own"] for x in library()["allowed"] + library()["profiles"]), said)
    service("allowed", "My school", "other.example")
    app.call("/api/library/restore", {"file": saved})
    now = library()
    check("the file brings everything back, beside what is here", [x["name"] for k in ("profiles", "allowed", "blocked") for x in now[k] if x["own"]]
          == ["Homework", "Relaxed", "My school", "My school 2", "Card games"], [x["name"] for x in now["allowed"]])
    again = app.call("/api/library/restore", {"file": saved})[1]["library"]
    check("twice changes nothing more", again == now)
    switch(homework)
    check("and it works", *settled(server, IPAD[1], new_example=o, en_wikipedia_org=o, other_example=b, cdn_example=b))

    made = 0
    while (said := profile(f"P{made}", []))[0] == 200:
        made += 1
    check("one profile more than AdGuard has tags is refused in words", 10 < made < 21 and "can tell apart only" in said[1]["error"], (made, said))
    check("and is not kept", not [x for x in library()["profiles"] if x["name"] == f"P{made}"])
    for x in library()["profiles"]:
        if re.fullmatch(r"P\d+", x["name"]):
            app.call("/api/library/remove", {"kind": "profiles", "id": x["id"]})
    switch("adguard")
    for kind in ("profiles", "allowed", "blocked"):
        for x in library()[kind]:
            if x["own"]:
                app.call("/api/library/remove", {"kind": kind, "id": x["id"]})
    app.call("/api/devices/remove", {"mac": IPAD[0]})
    return saved


def history(server: agh.TestAGH, app: App) -> None:
    """The log of what was changed, when, and from where."""
    print("History")
    file, state = app.state / "history.jsonl", app.state / "state.json"
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel"))

    def log() -> list[tuple]:
        return [(", ".join(e["about"]), e["what"], e["by"]) for e in app.call("/api/history")[1]["history"]]

    def restart(before: object = lambda: None) -> None:
        """Its first round comes at once, and looks at AdGuard."""
        app.stop()
        before()
        app.start()
        time.sleep(FIRST_ROUND)

    def did(what: str, path: str, body: dict, *want: tuple, **more: object) -> None:
        before = len(log())
        said = app.call(path, body, **more)
        now = log()
        got = now[:len(now) - before] if len(now) < 500 else now[:len(want)]
        check(what, said[0] == 200 and got == list(want), (said[0], got))

    restart(lambda: file.unlink(missing_ok=True))
    check("not without logging in", app.call("/api/history", headers={"Cookie": ""})[0] == 401)
    check("a start changes nothing", log() == [], log())
    ip = "From 127.0.0.9"
    for mac, name in ((LAPTOP[0], "Laptop"), (IPAD[0], "Blue iPad")):
        app.call("/api/devices/put", {"mac": mac, "name": name})
    app.call("/api/modes", {"changes": [{"mac": m, "mode": "adguard"} for m in (IPAD[0], LAPTOP[0], "others")]})
    app.call("/api/schedule", {"mac": "all", "changes": []})
    devices = app.call("/api/state")[1]["devices"]
    check("the devices that this needs", [d["name"] for d in devices] == ["Laptop", "Blue iPad"], devices)
    restart(lambda: file.unlink(missing_ok=True))

    both = [{"mac": IPAD[0], "mode": "study"}, {"mac": LAPTOP[0], "mode": "study"}]
    did("several devices at once are one entry", "/api/modes", {"changes": both}, ("Laptop, Blue iPad", "AdGuard → Study", ip))
    did("the same again is none", "/api/modes", {"changes": both})
    did("a device of the network is named", "/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "adguard"}]},
        ("Laptop", "Study → AdGuard", "From Blue iPad"), source=IPAD[1])
    did("one that is not set up too", "/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "study"}]},
        ("Laptop", "AdGuard → Study", "From Pixel"), source=PHONE[1])
    did("another by its address and kind", "/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "adguard"}]},
        ("Laptop", "Study → AdGuard", f"{ip} (iPhone)"), headers={"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X)"})
    until = int(time.time()) + 3
    did("a timer", "/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "adguard-off", "until": until}]},
        ("Laptop", f"AdGuard → AdGuard off until {{t:{until}}}, then AdGuard", ip))
    time.sleep(5)
    check("and its end", log()[0] == ("Laptop", "AdGuard off → AdGuard", "Timer"), log()[0])
    before = log()
    check("a refused change is none", app.call("/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": "party"}]})[0] == 400 and log() == before)
    plan = [{"at": 1020, "mode": "study"}, {"at": 1080, "mode": None}]
    did("the house schedule", "/api/schedule", {"mac": "all", "changes": plan}, ("House schedule", "nothing → Study {m:1020}–{m:1080}", ip))
    did("a device's own", "/api/schedule", {"mac": LAPTOP[0], "follows": True, "changes": [{"at": 0, "mode": "study"}]},
        ("Laptop", "Own schedule: nothing → Study all day", ip))
    did("one that is switched off", "/api/schedule", {"mac": LAPTOP[0], "follows": False, "changes": []},
        ("Laptop", "Its schedule is off", ip), ("Laptop", "Own schedule: Study all day → nothing", ip))
    did("all schedules", "/api/schedules", {"on": False}, ("Schedules", "Switched off", ip))
    app.call("/api/schedules", {"on": True})
    app.call("/api/schedule", {"mac": LAPTOP[0], "follows": True, "changes": []})
    did("a new device", "/api/devices/put", {"mac": PHONE[0], "name": "Phone", "mode": "study"}, ("Phone", "Device added, on Study", ip))
    did("a new name", "/api/devices/put", {"mac": PHONE[0], "name": "Pixel"}, ("Pixel", "Renamed from Phone", ip))

    did("a service", "/api/library/service", {"kind": "allowed", "name": "Log school", "domains": ["a.example", "b.example"]},
        ("Log school", "Allowed service added: a.example, b.example", ip))
    key = next(s["id"] for s in app.call("/api/library")[1]["allowed"] if s["name"] == "Log school")
    did("its domains and name", "/api/library/service", {"kind": "allowed", "id": key, "name": "Log class", "domains": ["b.example", "c.example"]},
        ("Log class", "Allowed service: renamed from Log school; domains added: c.example; domains removed: a.example", ip))
    made = {"name": "Log study", "says": "", "color": "#2f6fdb", "picture": None, "only": [key], "blocks": [], "block_services": [], "layer": LAYER}
    did("a profile", "/api/library/profile", made, ("Log study", "Profile added", ip))
    mine = next(p["id"] for p in app.call("/api/library")[1]["profiles"] if p["name"] == "Log study")
    did("what it does", "/api/library/profile", {**made, "id": mine, "only": [key, "wikipedia"], "block_services": ["reddit"], "layer": LAYER | {"services": False}},
        ("Log study", "Profile: allowed services added: Wikipedia; blocked services added: Reddit; Services blocked for every device off", ip))
    app.call("/api/modes", {"changes": [{"mac": PHONE[0], "mode": mine}]})
    did("one in use that is deleted, and what follows", "/api/library/remove", {"kind": "profiles", "id": mine, "instead": "adguard"},
        ("Log study", "Profile deleted", ip), ("Pixel", "Log study → AdGuard", ip))
    did("a service that is deleted", "/api/library/remove", {"kind": "allowed", "id": key}, ("Log class", "Allowed service deleted", ip))
    did("a device that is removed", "/api/devices/remove", {"mac": PHONE[0]}, ("Pixel", "Device removed", ip))
    did("AdGuard's switch, used here", "/api/protection", {"on": False}, ("AdGuard", "Protection off", ip))
    did("and back", "/api/protection", {"on": True}, ("AdGuard", "Protection on", ip))
    did("a login", "/api/login", {"password": PASSWORD}, ("This app", "Logged in", ip))
    did("a PIN", "/api/password", {"password": PASSWORD, "new": "314159"}, ("PIN", "Changed", ip))
    app.call("/api/password", {"password": "314159", "new": PASSWORD})
    check("no PIN or session is in it", PASSWORD not in file.read_text() and app.cookie.split("=")[1] not in file.read_text())

    house, rules = server.api("blocked_services/get"), server.api("filtering/status")["user_rules"]
    before, more = log(), next(i for i in ("reddit", "discord", "tiktok", "twitch") if i not in house["ids"])

    def elsewhere() -> None:
        server.api("blocked_services/update", house | {"ids": [*house["ids"], more]}, "PUT")
        server.api("filtering/set_rules", {"rules": [*rules, "@@||log.example^"]})
        server.api("safebrowsing/enable", {})
        server.api("protection", {"enabled": False})

    was_safe = server.api("safebrowsing/status")["enabled"]
    restart(elsewhere)
    now = log()
    seen = {(what, by) for about, what, by in now[:len(now) - len(before)] if about == "AdGuard"}
    want = {"Protection off", "Custom rules added: @@||log.example^", f"Blocked services added: {more.title()}", *([] if was_safe else ["Safe browsing on"])}
    check("what is changed on AdGuard's own pages", {(w.lower(), by) for w, by in seen} == {(w.lower(), "In AdGuard") for w in want}, seen)
    server.api("blocked_services/update", house, "PUT")
    server.api("filtering/set_rules", {"rules": rules})
    server.api("protection", {"enabled": True})
    if not was_safe:
        server.api("safebrowsing/disable", {})
    restart()

    def forget() -> None:
        old = json.loads(state.read_text())
        del old["seen"]
        state.write_text(json.dumps(old))

    file_of = lambda: json.loads(state.read_text())
    restart(lambda: state.write_text(json.dumps(file_of() | {"network": "192.168.10.0/24"})))
    check("another network of the router", log()[0] == ("The network", "192.168.10.0/24 → 127.0.1.0/24", "The app itself"), log()[0])
    before = log()
    restart(forget)
    check("the first look at AdGuard, after an update, is no change", log() == before, log()[:3])
    switch = lambda mode: app.call("/api/modes", {"changes": [{"mac": LAPTOP[0], "mode": mode}]})[0]
    restart(lambda: file.write_text(file.read_text() + '{"at": 17, "abo'))
    check("a line cut short by a power failure is left out", log() == before, log()[:3])
    check("and does not spoil the next", switch("study") == 200 and [json.loads(line) for line in file.read_text().splitlines()][-1]["what"] == "AdGuard → Study")
    restart(lambda: file.write_text("".join(json.dumps({"at": i, "about": ["Old"], "what": str(i), "by": ""}) + "\n" for i in range(600))))
    switch("adguard")
    kept = [json.loads(line) for line in file.read_text().splitlines()]
    check("only the last 500 stay, also in the file", len(log()) == len(kept) == 500 and kept[0]["what"] == "101" and kept[-1]["about"] == ["Laptop"], (len(log()), len(kept), kept[0]))
    size, other = file.stat().st_size, app.state / "other"
    switch("study")
    check("one more is only added to the file", 0 < file.stat().st_size - size < 200 and file.stat().st_mode & 0o777 == 0o600, file.stat())
    other.write_text("safe")
    file.unlink()
    file.symlink_to(other)
    check("a link is not followed, and the change is made all the same", switch("adguard") == 200 and other.read_text() == "safe"
          and app.call("/api/state")[1]["devices"][0]["mode"] == "adguard")
    file.unlink()
    app.call("/api/schedule", {"mac": "all", "changes": []})
    for mac in (IPAD[0], LAPTOP[0]):
        app.call("/api/devices/remove", {"mac": mac})


def use_profiles(app: App, data: dict) -> None:
    app.profiles = app.state / "profiles.json"
    app.profiles.write_text(json.dumps(data))
    if app.proc.poll() is None:
        app.stop()
    app.start()
    time.sleep(FIRST_ROUND)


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
        page.click(".device[data-mode=teen] .name")
        page.click("#plan-profile")
        page.click("#more")
        page.wait_for_timeout(300)
        page.screenshot(path=folder / "other-plan.png")
        page.click("[data-close]")
        page.click("#toast button")
        page.click("#leave-one")
        page.wait_for_selector("#home:not([hidden])")
        page.click("#to-library")
        for see in ("teen", "night"):
            page.click(f"[data-profile={see}]")
            page.wait_for_selector("#sheet[open] .mode")
            page.wait_for_timeout(300)
            page.screenshot(path=folder / f"other-{see}.png")
            page.click("[data-close]")
        page.set_viewport_size({"width": 1280, "height": 860})
        page.screenshot(path=folder / "other-computer.png")
        page.click("#leave-library")
        page.wait_for_selector(".device")
        page.set_viewport_size({"width": 320, "height": 640})
        check("no sideways scroll at 320 px", not page.evaluate("document.documentElement.scrollWidth > innerWidth"))
        page.screenshot(path=folder / "other-small.png")
        browser.close()
    check("no script errors", not errors, errors)


def library_shots(app: App, folder: Path, page: object, shot: object) -> None:
    """Profiles and services, made and changed as a person does it."""
    def top(px: int = 0) -> None:
        page.evaluate(f"document.getElementById('sheet').scrollTop = {px}")

    def full(name: str) -> None:
        """The whole of a sheet that is longer than the screen."""
        high = page.evaluate("document.getElementById('sheet-body').scrollHeight")
        page.set_viewport_size({"width": 390, "height": max(844, high + 60)})
        shot(name)
        page.set_viewport_size({"width": 390, "height": 844})

    def small_buttons(where: str) -> None:
        low = [(b.evaluate("e => e.getBoundingClientRect().height"), b.inner_text() or b.get_attribute("aria-label")) for b in page.locator(f"{where} button:visible").all()]
        check(f"{where}: every button is at least 44 px high", min(low)[0] >= 44, min(low))

    def done(what: str) -> None:
        page.wait_for_selector(f"#toast:has-text('{what}')")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        page.evaluate("document.getElementById('toast').innerHTML = ''")

    def slow(route: object) -> None:
        page.wait_for_timeout(1200)
        route.continue_()

    page.route("**/api/library", slow)
    page.click("#to-library")
    page.wait_for_selector("#library .wait")
    shot("library-loading")
    page.wait_for_selector("[data-profile=study]")
    page.unroute("**/api/library")
    shot("library-profiles")
    small_buttons("#library")
    page.click("[data-profile=study]")
    page.wait_for_selector("#sheet[open] .mode")
    page.locator(".sites summary").first.click()
    shot("phone-study")
    check("a built-in profile can only be copied", page.locator("#copy").count() == 1 and not page.locator("#edit, #drop").count())
    full("phone-study-full")
    page.click("[data-close]")
    for see in ("adguard", "adguard-off"):
        page.click(f"[data-profile={see}]")
        page.wait_for_selector("#sheet[open] .mode")
        full(f"phone-{see}")
        page.click("[data-close]")

    page.click("[data-tab=allowed]")
    shot("library-allowed-empty")
    page.click("[data-service=khanacademy]")
    shot("library-built-in-service")
    page.click("[data-close]")
    page.click("[data-new=allowed]")
    shot("service-new")
    page.click("#service .keep button")
    page.wait_for_selector("#toast:has-text('Give the service a name')")
    page.fill("#service-name", "My school")
    page.fill("#more-domains", "https://school.example/\nportal.example/login\ncom")
    page.click("#add-domains")
    page.wait_for_selector("#service .warn")
    shot("service-wrong-lines")
    page.set_input_files("#domain-file", {"name": "school.txt", "mimeType": "text/plain", "buffer": b"# school\nfiles.example\nschool.example\ncdn.example\n"})
    page.wait_for_selector(".domains >> text=cdn.example")
    check("typed and uploaded addresses come together", page.locator(".domains li").all_inner_texts() == ["school.example", "files.example", "cdn.example"],
          page.locator(".domains li").all_inner_texts())
    page.click("[data-out='files.example']")
    page.click("#sheet [data-close]")
    page.wait_for_selector("#toast:has-text('not saved')")
    shot("service-unsaved")
    check("closing does not lose what is not saved", page.input_value("#service-name") == "My school")
    page.route("**/api/library/service", lambda route: route.fulfill(status=502, json={"error": "AdGuard is not answering. Nothing was changed."}))
    page.click("#service .keep button")
    page.wait_for_selector("#toast:has-text('not answering')")
    check("nor does a failed save", page.input_value("#service-name") == "My school" and page.locator(".domains li").count() == 2)
    page.unroute("**/api/library/service")
    page.click("#toast button:has-text('Try again')")
    done("My school is saved")
    shot("library-allowed")

    page.click("[data-tab=blocked]")
    shot("library-blocked")
    page.fill("#adguard input", "discrod")
    found = page.locator("#adguard .line").all_inner_texts()
    check("a name typed wrong is still found, and few others", "Discord" in found and len(found) < 4, found)
    page.fill("#adguard input", "youtub")
    shot("library-search")
    page.fill("#adguard input", "")

    page.click("[data-tab=profiles]")
    page.click("[data-new=profile]")
    full("profile-new")
    page.fill("#profile-name", "Homework")
    page.click("[data-picture=kite]")
    page.click("[data-shut=true]")
    page.click("#allowed")
    check("a new profile starts with what keeps a device connected", page.locator("[data-tick][aria-checked=true]").all_inner_texts()[0].startswith("Connection"))
    page.locator("[data-tick]", has_text="My school").click()
    page.locator("[data-tick]", has_text="Khan Academy").click()
    shot("profile-allowed")
    small_buttons("#sheet")
    page.click("#done")
    page.click("#blocked")
    page.click("#adguard-ticks [data-fold-all]")
    page.wait_for_timeout(200)
    check("all sections open", page.locator("#adguard-ticks .fold[aria-expanded=false]").count() == 0
          and page.locator("#adguard-ticks [data-tick]").count() > 100)
    page.click("#adguard-ticks [data-fold-all]")
    page.click("#adguard-ticks [data-fold=shopping]")
    page.locator("#adguard-ticks [data-tick=amazon]").click()
    page.fill("#adguard-ticks input", "tik")
    page.locator("#adguard-ticks [data-tick=tiktok]").click()
    shot("profile-search")
    page.fill("#adguard-ticks input", "")
    check("a section counts what is chosen", "1 chosen" in page.inner_text("#adguard-ticks [data-fold=shopping]"))
    page.locator("#adguard-ticks [data-fold=shopping]").scroll_into_view_if_needed()
    shot("profile-blocked")
    page.click("#add-service")
    page.fill("#service-name", "Card games")
    page.fill("#more-domains", "cards.example\nschool.example")
    shot("profile-add-service")
    page.click("#service .keep button")  # takes what was typed too
    page.wait_for_selector("[data-tick]:has-text('Card games')")
    check("a service added on the way is chosen", page.locator("[data-tick]", has_text="Card games").get_attribute("aria-checked") == "true")
    page.click("[data-back-to]")
    page.wait_for_selector("#clashes .warn")
    check("what blocks an allowed service is named", page.locator("#clashes .warn").count() == 2, page.inner_text("#clashes"))
    full("profile-clash")
    small_buttons("#sheet")
    page.click("#lists")
    check("without AdGuard's layer its parts are gone", not page.locator("#adult").count())
    page.click("#lists")
    page.click("#malware")
    page.go_back()
    page.wait_for_selector("#toast:has-text('not saved')")
    check("the phone's Back does not lose it either", page.input_value("#profile-name") == "Homework")
    page.click("#profile .keep button")
    done("Homework is saved")
    shot("library-own-profile")
    made = next(x for x in app.call("/api/library")[1]["profiles"] if x["name"] == "Homework")
    check("it is saved as it was made", (len(made["only"]), len(made["blocks"]), made["block_services"], made["layer"]["malware"], made["layer"]["adult"], made["picture"])
          == (3, 1, ["amazon", "tiktok"], False, None, "/pictures/kite.svg"), made)

    page.locator("[data-profile^=own-]").click()
    page.wait_for_selector("#sheet[open] .mode")
    full("profile-own")
    page.click("#copy")
    check("a copy starts from it", page.input_value("#profile-name") == "Homework copy")
    page.click("#profile .keep button")
    done("Homework copy is saved")
    page.go_back()
    page.wait_for_selector("#home:not([hidden])")
    for n in range(8):
        reply = app.call("/api/library/profile", {**made, "id": None, "picture": None, "name": f"Another profile, no. {n}"})
        check(f"profile {n + 6} is made", reply[0] == 200, reply)
    page.reload()
    page.wait_for_selector(".device")
    page.select_option(".device[data-mode=adguard] select", label="Homework copy")
    page.wait_for_selector("#toast:has-text('Homework copy')")
    page.evaluate("document.getElementById('toast').innerHTML = ''; scrollTo(0, 0)")
    shot("home-many-profiles")
    page.set_viewport_size({"width": 320, "height": 640})
    page.evaluate("document.querySelector('.device').scrollIntoView()")
    shot("small-many-profiles")
    page.click("#name-all")
    page.click("#plan-profile")
    page.select_option("#paint", label="Another profile, no. 7")
    check("a profile is chosen for a time", page.locator("#paint option:checked").inner_text() == "Another profile, no. 7"
          and page.locator(".zone.on.tint").count() > 0)
    shot("small-plan-many-profiles")
    page.click("[data-close]")
    check("a schedule that is not saved does not go unasked", "not saved" in page.inner_text("#toast") and page.locator("#sheet[open]").count() == 1)
    page.click("#toast button")
    page.click("#leave-one")
    page.wait_for_selector("#home:not([hidden])")
    page.evaluate("scrollTo(0, 0)")
    page.click("#to-library")
    page.wait_for_selector("[data-profile=study]")
    shot("small-library")
    page.set_viewport_size({"width": 390, "height": 844})
    page.locator("[data-profile]", has_text="Homework copy").click()
    page.wait_for_selector("#drop")
    page.click("#drop")
    page.wait_for_selector("#instead")
    check("deleting waits for a profile to use instead", page.is_disabled("#drop"))
    page.select_option("#instead", "adguard")
    shot("profile-delete")
    page.click("#drop")
    done("Homework copy is deleted")

    page.locator("[data-profile]", has_text="Homework").click()
    page.click("#edit")
    page.emulate_media(color_scheme="dark")
    full("profile-dark")
    page.click("#blocked")
    shot("profile-blocked-dark")
    page.set_viewport_size({"width": 320, "height": 640})
    shot("small-profile-blocked")
    page.click("#done")
    shot("small-profile")
    page.emulate_media(color_scheme="light")
    page.click("[data-close]")
    page.wait_for_timeout(300)
    check("with nothing changed it just closes", not page.locator("#sheet[open]").count())
    page.set_viewport_size({"width": 1280, "height": 860})
    shot("computer-library")
    page.click("[data-tab=blocked]")
    shot("computer-blocked")
    page.set_viewport_size({"width": 390, "height": 844})

    page.click("[data-tab=profiles]")
    with page.expect_download() as got:
        page.click("a[download]")
    got.value.save_as(folder / "saved.json")
    page.locator("[data-profile]", has_text="Homework").click()
    page.click("#drop")
    page.click("#drop.sure, #drop")
    done("Homework is deleted")
    page.set_input_files("#restore-file", folder / "saved.json")
    page.wait_for_selector("#go")
    shot("library-restore")
    page.click("#go")
    done("Restored")
    check("a saved file brings a deleted profile back", page.locator("[data-profile]", has_text="Homework").count() == 1)
    for kind in ("profiles", "allowed", "blocked"):
        for x in app.call("/api/library")[1][kind]:
            if x["own"]:
                app.call("/api/library/remove", {"kind": kind, "id": x["id"]})
    page.reload()
    page.wait_for_selector("[data-profile=study]")
    page.click("#leave-library")
    page.wait_for_selector("#home:not([hidden])")
    check("back from a page that was loaded again stays in the app", page.url.endswith(f":{app.port}/"), page.url)
    page.wait_for_selector(".device")


def shots(app: App, folder: Path, status: dict) -> None:
    import cv2
    from playwright.sync_api import sync_playwright

    from harness import CHROME_DIR

    folder.mkdir(parents=True, exist_ok=True)
    app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel-9"), ("5c:00:00:00:00:04", "127.0.1.14", "Chromebook"))
    app.heard(ipad="wl0", laptop="lan2", phone="wl0")
    app.call("/api/modes", {"changes": [{"mac": "others", "mode": "study"}]})
    print("Pages in a browser")
    errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROME_DIR / "chrome"))
        phone = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2,
                                    has_touch=True, is_mobile=True)
        page = phone.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: m.type == "error" and not re.search("40[019]|502|ERR_FAILED", m.text)
                and "CONNECTION_REFUSED" not in m.text and errors.append(m.text))

        def shot(name: str) -> None:
            page.wait_for_timeout(400)
            wide = page.evaluate("document.documentElement.scrollWidth > innerWidth")
            check(f"{name}: no sideways scroll", not wide)
            page.screenshot(path=folder / f"{name}.png")

        page.goto(f"http://127.0.0.1:{app.port}/")
        page.wait_for_selector("#login:not([hidden])")
        shot("phone-login")
        names = page.evaluate("""async () => [document.title, ...[...document.querySelectorAll("#login h1, #home h1")].map(h => h.textContent.trim()),
            (await (await fetch(document.querySelector("link[rel=manifest]").href)).json()).name]""")
        check("the app has one name: tab, login, page and home screen", names == ["Parental Controls"] * 4, names)
        page.fill("#password", "000000")
        page.wait_for_selector("#login-error:has-text('not right')")
        check("a wrong PIN is taken away, and the next can be typed", page.input_value("#password") == "" and page.evaluate("document.activeElement.id") == "password")
        shot("phone-login-wrong")
        page.keyboard.type(PASSWORD)  # the last digit sends it
        page.wait_for_selector(".empty")
        shot("phone-empty")
        page.click("[data-add]")
        page.wait_for_selector(".code")
        shot("phone-code")
        code = re.sub(r"\D", "", page.inner_text(".code"))
        read = cv2.QRCodeDetector().detectAndDecode(cv2.imread(str(folder / "phone-code.png")))[0]
        check("the QR code has the page's address and the code", read == f"http://127.0.1.1:{app.port}/setup#{code}", read)
        other = phone.new_page()
        other.goto(read.replace("127.0.1.1", "127.0.0.1"))
        other.wait_for_selector(".error:has-text('connected to the router')")  # this browser is not on the network
        check("which sends it by itself, once", other.input_value("#code") == code and "#" not in other.url, other.url)
        other.close()
        app.call("/api/claim", {"code": code}, IPAD[1])
        page.wait_for_selector("#device", timeout=20000)
        page.fill("#device-name", "Blue iPad")
        page.select_option("#start-on", "study")
        shot("phone-set-up")
        page.click("#device .main")
        page.wait_for_selector(".device")
        page.wait_for_selector(".device:has-text('Blue iPad')")
        said = page.locator("#strangers small").all_inner_texts()
        check("a device that is not set up says where it is plugged in", said == ["Cable, port 2 · 127.0.1.12", "Wi-Fi · 127.0.1.13", "127.0.1.14"], said)
        page.locator("#strangers").scroll_into_view_if_needed()
        shot("phone-not-set-up")
        for name, new, mode in (("laptop", "Family laptop", "adguard"), ("Pixel-9", "Pixel", "adguard-off")):
            page.locator("#strangers li", has_text=name).get_by_role("button").click()
            page.fill("#device-name", new)
            page.select_option("#start-on", mode)
            page.click("#device .main")
            page.wait_for_selector(f".device[data-mode={mode}]:has-text('{new}')")
        page.click("#name-all")
        page.wait_for_selector("#one h1:has-text('All your devices')")
        shot("all-profile")
        page.click("#plan-profile")
        shot("phone-plan-empty")
        page.click("#more")
        shot("phone-plan")
        check("a first period is a night", page.inner_text(".zone-edit h3") == "10:00 PM to 7:00 AM, overnight",
              page.inner_text(".zone-edit h3"))
        track, grip = page.locator(".track").bounding_box(), page.locator("[data-end=from]").bounding_box()
        page.mouse.move(grip["x"] + 22, grip["y"] + 22)
        page.mouse.down()
        page.mouse.move(track["x"] + track["width"] * 21 / 24, grip["y"] + 22, steps=8)
        page.mouse.up()
        check("dragging the start to 9 PM", page.inner_text("#from") == "9:00 PM", page.inner_text("#from"))
        page.click("#save-plan")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        page.go_back()
        page.click(".device[data-mode=adguard] .name")
        page.click("#plan-profile")
        page.click("#more")
        page.click("#from")
        for key in ("hour='3'", "half='720'"):
            page.click(f"[data-{key}]")
        shot("phone-time")
        page.click("#to")
        for key in ("hour='9'", "half='720'", "hour='3'", "minute='45'"):  # over the night and back
            page.click(f"[data-{key}]")
        page.click("#to")
        check("a short period", page.inner_text(".zone-edit h3") == "3:00 PM to 3:45 PM", page.inner_text(".zone-edit h3"))
        page.mouse.click(track["x"] + track["width"] * .4, page.locator(".track").bounding_box()["y"] + 20)
        shot("phone-plan-blank")
        page.mouse.click(track["x"] + track["width"] * (15.4 / 24) + 12, page.locator(".track").bounding_box()["y"] + 20)
        check("a tap close to a short period picks it", page.inner_text(".zone-edit h3") == "3:00 PM to 3:45 PM")
        shot("phone-plan-short")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("computer-plan")
        page.set_viewport_size({"width": 390, "height": 844})
        page.click("#save-plan")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        day = next(d for d in app.call("/api/state")[1]["devices"] if d["mode"] == "adguard")["day"]
        check("the device's day joins both schedules", day == [
            {"at": 420, "mode": None}, {"at": 900, "mode": "study"}, {"at": 945, "mode": None}, {"at": 1260, "mode": "study"}], day)
        page.click("#leave-one")
        page.wait_for_selector("#home:not([hidden])")
        asked: list[str] = []

        def slowly(route: object) -> None:
            asked.append(route.request.url)
            page.wait_for_timeout(3000)
            route.continue_()

        page.route("**/api/schedules", slowly)
        page.evaluate("for (let i = 0; i < 3; i++) document.getElementById('schedules').click()")
        page.wait_for_selector("#schedules.busy[aria-checked=false]")
        shot("phone-tapped")
        page.wait_for_selector("#toast:has-text('Still working')")
        shot("phone-busy")
        page.wait_for_selector("#schedules:not(.busy)[aria-checked=false]")
        check("more taps on a button at work do nothing", len(asked) == 1, len(asked))
        page.unroute("**/api/schedules")
        waiting: list[object] = []
        page.route("**/api/modes", lambda route: waiting.append(route) if '"internet"' not in route.request.post_data else route.continue_())
        page.select_option(".device[data-mode=adguard-off] select", "study")
        page.locator(".device[data-mode=adguard-off] [data-net]").click()
        page.wait_for_selector(".device[data-mode=adguard-off] [data-net]:not(.busy)[aria-checked=false]")
        check("one answer leaves alone what another button waits for", page.locator(".device[data-mode=adguard-off] .choose.busy select:disabled").count() == 1
              and page.input_value(".device[data-mode=adguard-off] select") == "study")
        waiting[0].continue_()
        page.wait_for_selector(".device[data-mode=study]:has-text('Pixel') [data-net]:not(.busy)[aria-checked=false]")
        page.unroute("**/api/modes")
        page.locator(".device:has-text('Pixel') [data-net]").click()
        page.wait_for_selector(".device:has-text('Pixel') [data-net]:not(.busy)[aria-checked=true]")
        page.locator(".device:has-text('Pixel') select").select_option("adguard-off")
        page.wait_for_selector(".device[data-mode=adguard-off] select:enabled")
        page.route("**/api/modes", lambda route: (page.wait_for_timeout(1500), route.fulfill(status=502, json={"error": "AdGuard is not answering"})))
        page.select_option(".device[data-mode=adguard-off] select", "study")
        page.wait_for_selector(".device[data-mode=adguard-off] .choose.busy select:disabled")
        check("a list shows what was chosen at once", page.input_value(".device[data-mode=adguard-off] select") == "study")
        shot("phone-chosen")
        page.wait_for_selector("#toast:has-text('not answering')")
        page.wait_for_timeout(5000)
        shot("phone-failed")
        check("a switch that failed goes back", page.input_value(".device[data-mode=adguard-off] select") == "adguard-off"
              and page.locator(".device[data-mode=adguard-off] select:enabled").count() == 1)
        page.unroute("**/api/modes")
        page.click("#toast button:has-text('Try again')")
        page.wait_for_selector("#toast:has-text('Pixel: Study')")
        page.click("#toast button:has-text('Undo')")
        page.wait_for_selector(".device[data-mode=adguard-off]")
        page.click("#schedules")
        page.wait_for_selector("#schedules[aria-checked=true]")
        page.click(".device[data-mode=adguard-off] .name")
        page.click("#one-when")
        page.click("[data-m='60']")
        shot("phone-timer")
        page.route("**/api/modes", lambda route: route.abort())
        page.click("#start")
        page.wait_for_selector("#sheet #toast:has-text('Cannot reach the app')")
        shot("phone-timer-failed")
        page.unroute("**/api/modes")
        page.click("#toast button:has-text('Try again')")
        page.wait_for_selector("#one-when:has-text('Until')")
        page.wait_for_selector("#sheet:not([open])", state="attached")
        page.click("#leave-one")
        page.wait_for_selector(".device[data-mode=adguard-off] .when:has-text('Until')")
        page.evaluate("document.getElementById('toast').innerHTML = ''; scrollTo(0, 0)")
        shot("phone-home")
        page.screenshot(path=folder / "phone-home-full.png", full_page=True)
        lost_shots(page, shot)
        bell_shots(app, page, shot)
        router_shots(app, page, shot)
        wifi_shots(app, page, shot)
        notice_shots(app, page, shot)
        page.locator(".device .name").first.click()
        shot("one-profile")
        page.click("#one [data-edit]")
        shot("phone-device")
        page.click("[data-close]")
        page.click("#leave-one")
        page.wait_for_selector("#home:not([hidden])")
        # Chrome's "Desktop site" opens the first address of a place in the history, whatever it was
        # rewritten to, so none is: the arrow goes back, also after the page was loaded again.
        here = lambda: page.evaluate("[location.hash, history.length, document.querySelector('#one .pick .on')?.textContent]")
        page.click("#name-others")
        page.click("#tab-internet")
        page.reload()
        page.wait_for_selector("#one h1")
        check("loaded again, a device's page is on the same tab", here()[::2] == ["#device/others", "Internet"], here())
        page.click("#leave-one")
        page.wait_for_selector("#home:not([hidden])")
        page.go_forward()
        page.wait_for_selector("#one:not([hidden])")
        check("and its arrow went back in the history", here()[::2] == ["#device/others", "Internet"], here())
        page.click("#leave-one")
        page.wait_for_selector("#home:not([hidden])")
        online_shots(app, folder, page, shot)
        library_shots(app, folder, page, shot)
        page.route("**/api/history", lambda route: (page.wait_for_timeout(1200), route.continue_()))
        page.click("#to-history")
        page.wait_for_selector("#history .wait")
        shot("history-loading")
        check("while it loads it says only that", page.inner_text("#history").split() == ["History", "Loading"], page.inner_text("#history"))
        page.wait_for_selector("#history .rows")
        page.unroute("**/api/history")
        shot("history")
        app.call("/api/schedules", {"on": False})
        page.wait_for_selector("#history li:first-child:has-text('Schedules')", timeout=15000)
        check("a change made meanwhile shows up", True)
        app.call("/api/schedules", {"on": True})
        text = page.inner_text("#history")
        check("times are written out", "{" not in text and re.search(r"\d:\d\d [AP]M–", text), text[:300])
        page.emulate_media(color_scheme="dark")
        page.set_viewport_size({"width": 320, "height": 640})
        shot("history-small-dark")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("history-computer")
        page.set_viewport_size({"width": 390, "height": 844})
        page.emulate_media(color_scheme="light")
        page.go_back()
        page.wait_for_selector("#home:not([hidden])")
        check("the phone's Back leaves it", page.locator("#history").is_hidden())
        page.goto(f"http://127.0.0.1:{app.port}/#history")
        page.wait_for_selector("#history .rows")
        page.click("#leave-history")
        page.wait_for_selector("#home:not([hidden])")
        app.call("/api/schedule", {"track": "internet", "mac": LAPTOP[0], "changes": [], "follows": True})
        page.click(".device[data-mode=adguard-off] select")
        page.evaluate("document.querySelector('.device').dataset.old = 1; state.strangers = [{mac: '5c:00:00:00:00:09', name: 'New one', ip: ''}]; draw()")
        check("a list that is open is not drawn again", page.locator("[data-old]").count() == 1)
        page.keyboard.press("Escape")
        page.evaluate("draw()")
        check("and is once it is closed", page.locator("[data-old]").count() == 0)
        check("all devices are said to be on different profiles", page.locator("#mode-all option:checked").inner_text() == "Different profiles")
        page.select_option("#mode-all", "study")
        page.wait_for_selector("#toast button")
        check("all devices on study", page.locator(".device[data-mode=study]").count() == 4)
        page.click("#toast button")
        page.wait_for_selector(".device[data-mode=adguard-off]")
        check("undo brings every mode back", page.locator(".device[data-mode=adguard]").count() == 1
              and "Until" in page.inner_text(".device[data-mode=adguard-off] .when"))
        page.click("#protection")
        shot("phone-protection")
        page.click("[data-off='60']")
        page.wait_for_selector("#protection[aria-checked=false]")
        page.evaluate("document.getElementById('toast').innerHTML = ''; scrollTo(0, 0)")
        shot("phone-unprotected")
        check("the switch says until when", "until" in page.inner_text("#protection"), page.inner_text("#protection"))
        page.click("#to-library")
        page.click("[data-profile=adguard]")
        page.wait_for_selector("#sheet .warn")
        page.wait_for_timeout(300)
        page.screenshot(path=folder / "phone-explain-unprotected.png")
        page.click("[data-close]")
        page.go_back()
        page.wait_for_selector("#home:not([hidden])")
        page.click("#protection")
        page.wait_for_selector("#protection[aria-checked=true]")
        page.evaluate("document.getElementById('toast').innerHTML = ''")
        page.emulate_media(color_scheme="dark")
        shot("phone-dark")
        page.emulate_media(color_scheme="light")
        page.set_viewport_size({"width": 1280, "height": 860})
        shot("computer-home")
        page.set_viewport_size({"width": 320, "height": 640})
        shot("small-home")
        small = [b.evaluate("e => e.getBoundingClientRect().height") for b in page.locator("#app button:visible, #app select:visible").all()]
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
            speed(app)
            trouble(server, app)
            round_four(server, app)
            no_internet(app)
            status = updates(app)
            own_library(server, app)
            history(server, app)
            online(server, app)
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
