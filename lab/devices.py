#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Can AdGuard and a profile app outside the children's router tell the devices
behind it apart, and can each device have its own mode?

Runs a private copy of such a network in virtual machines (vmnet.py): the router
set up by router/apply.sh, AdGuard and the real app on one machine, and two devices.
lab/router/ holds the router's settings before the change.

    ./devices.py IMAGE [SEED]

It ends with apply.sh alone: its commands in random orders, with waits and power cuts,
and each of them stopped after every one of its lines.

IMAGE is openwrt-24.10.0-x86-64-generic-squashfs-combined.img, unpacked, from
https://downloads.openwrt.org/releases/24.10.0/targets/x86/64/
"""

from __future__ import annotations

import io
import json
import os
import random
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import bcrypt

import agh
from vmnet import VM, Hub

ADGUARD, APP, ROUTER = "192.168.10.2", "192.168.10.3", "192.168.10.4"
CHILDREN = "192.168.20.0/24"
LAB = Path(__file__).resolve().parent
ROUTER_FILES = LAB.parent / "router"
PYTHON = "cpython-3.11-linux-x86_64-musl"  # OpenWrt's C library, and Debian 12's Python version
PASSWORD = "a-password-for-the-lab"
OPEN = "11.22.33.44"  # what the pretend internet answers for every name
MACS = {"tablet": "02:00:00:00:02:01", "laptop": "02:00:00:00:02:02"}
SETUP_NAME = "setup.home.arpa"

# Shows a device the address its requests arrive with.
ADDRESS_PAGE = """#!/bin/sh
printf 'Content-Type: text/plain\\r\\n\\r\\n%s\\n' "$REMOTE_ADDR"
"""

# The parent's browser: api.py PATH [JSON]. Logs in the first time.
API = f"""#!/tmp/python/bin/python3.11
import http.client, json, pathlib, sys
kept = pathlib.Path("/tmp/cookie")
def call(path, body=None):
    conn = http.client.HTTPConnection("{APP}", timeout=20)
    head = {{"Content-Type": "application/json", "Cookie": kept.read_text() if kept.exists() else ""}}
    conn.request("POST" if body else "GET", path, body, head)
    reply = conn.getresponse()
    if cookie := reply.getheader("Set-Cookie"):
        kept.write_text(cookie.split(";")[0])
    return reply.read().decode()
if not kept.exists():
    call("/api/login", json.dumps({{"password": "{PASSWORD}"}}))
print(call(*sys.argv[1:]))
"""

# "bGFiOmxhYg==" is lab:lab, the test AdGuard's login.
FETCH = """#!/bin/sh
# fetch URL [JSON]
if [ -n "$2" ]
then uclient-fetch -q -T 10 -O - --header='Authorization: Basic bGFiOmxhYg==' \\
     --header='Content-Type: application/json' --post-data="$2" "$1"
else uclient-fetch -q -T 10 -O - --header='Authorization: Basic bGFiOmxhYg==' "$1"; fi
"""

failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if detail != "" else ""),
          flush=True)


def python_archive() -> bytes:
    """A Python for the machine that runs the app; OpenWrt's image has none."""
    home = agh.STATE / "python"
    subprocess.run(["uv", "python", "install", "--quiet", "--no-bin", PYTHON], check=True,
                   env=os.environ | {"UV_PYTHON_INSTALL_DIR": str(home)})
    root = (home / PYTHON).resolve()
    skip = re.compile(r"/(test|idlelib|tkinter|ensurepip|site-packages|lib2to3|config-[^/]*|__pycache__|"
                      r"tcl[^/]*|tk[^/]*|itcl[^/]*|thread\d[^/]*|libtcl[^/]*|share|include)(/|$)")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as tar:
        tar.add(root, "python", filter=lambda i: None if skip.search(i.name) else i)
    return out.getvalue()


def app_archive() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name in ("app", "sites", "profiles.json"):
            tar.add(LAB.parent / name, name, filter=lambda i: None if "__pycache__" in i.name else i)
    return out.getvalue()


class Net:
    def __init__(self, directory: Path, image: Path):
        lan, wan = Hub(directory, "lan"), Hub(directory, "wan")
        self.hubs = [lan, wan]
        router = {f"/etc/config/{n}": (LAB / "router" / n).read_text()
                  for n in ("network", "firewall", "dhcp")}
        router["/root/apply.sh"] = (ROUTER_FILES / "apply.sh").read_text()
        self.send_list = (ROUTER_FILES / "crontab").read_text().replace("APP_IP", APP).strip()

        conf = agh.config(3000, 53, bcrypt.hashpw(b"lab", bcrypt.gensalt(4)).decode(),
                          ["127.0.0.1:5355"], None)
        conf["http"]["address"] = "127.0.0.1:3000"
        conf["dns"]["bind_hosts"] = ["0.0.0.0"]
        conf["filters"] = conf["filters"][1:]
        # These two ask servers on the internet.
        conf["filtering"] |= {"parental_enabled": False, "safebrowsing_enabled": False}
        conf["filtering"]["blocked_services"] = {"schedule": {"time_zone": "UTC"}, "ids": ["tiktok"]}
        prox = {"/tmp/agh/AdGuardHome": agh.install()[0].read_bytes(),
                "/tmp/agh/AdGuardHome.yaml": json.dumps(conf), 
                "/root/fetch": FETCH, "/root/api.py": API, "/srv/cgi-bin/address": ADDRESS_PAGE,
                "/root/python.tgz": python_archive(), "/root/app.tgz": app_archive()}

        device_net = ("config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n"
                      "\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\n"
                      "config device 'card'\n\toption name 'eth0'\n"
                      "config interface 'lan'\n\toption device 'eth0'\n\toption proto 'dhcp'\n"
                      "config interface 'lan6'\n\toption device 'eth0'\n\toption proto 'dhcpv6'\n")
        self.vms: list[VM] = []
        self.router = self._vm(directory, "router", image,
                               [(lan, "02:00:00:00:01:01"), (wan, "02:00:00:00:01:02")], router)
        self.prox = self._vm(directory, "prox", image, [(wan, "02:00:00:00:03:01")], prox, 512)
        self.devices = {n: self._vm(directory, n, image, [(lan, mac)],
                                    {"/etc/config/network": device_net})
                        for n, mac in MACS.items()}

        self.router.run("service network restart; sleep 5; service firewall restart; "
                        "service dnsmasq restart; service odhcpd restart")
        self.prox.run("for s in firewall dnsmasq odhcpd uhttpd network; do service $s stop; done; "
                      "sleep 1; killall dnsmasq; ip link set lo up; ip addr add 127.0.0.1/8 dev lo; ip link set eth0 nomaster; ip addr flush dev eth0; ip link set eth0 up; "
                      f"ip addr add {ADGUARD}/24 dev eth0; ip addr add {APP}/24 dev eth0; "
                      "ip route add default via 192.168.10.1")
        self.prox.run(f"(dnsmasq -k -C /dev/null -p 5355 -a 127.0.0.1 -R -h --address=/#/{OPEN} "
                      ">/dev/null 2>&1 &); "
                      f"uhttpd -p {APP}:8080 -h /srv; "
                      "cd /tmp/agh && (./AdGuardHome --no-check-update -w /tmp/agh "
                      ">/tmp/agh.log 2>&1 &)")
        for _ in range(30):
            if "running" in self.prox.run("/root/fetch http://127.0.0.1:3000/control/status"):
                break
            time.sleep(1)
        else:
            raise RuntimeError(self.prox.run("tail -8 /tmp/agh.log; /root/fetch http://127.0.0.1:3000/control/status"))
        # Both start with a DHCP server of their own.
        for command in ("for s in firewall dnsmasq odhcpd uhttpd; do service $s stop; done",
                        "service network restart; sleep 8"):
            for vm in self.devices.values():
                vm.run(command)

    def _vm(self, *args) -> VM:
        vm = VM(*args)
        self.vms.append(vm)
        return vm

    def close(self) -> None:
        for vm in self.vms:
            vm.stop()
        for hub in self.hubs:
            hub.close()

    def adguard(self, path: str) -> dict | None:
        out = self.prox.run(f"/root/fetch http://127.0.0.1:3000/control/'{path}'")
        return json.loads(out) if out.startswith(("{", "[")) else None

    def start_app(self) -> None:
        env = {"ADGUARD_URL": "http://127.0.0.1:3000", "ADGUARD_USER": "lab", "ADGUARD_PASSWORD": "lab",
               "ROUTER_IP": ROUTER, "CHILDREN_NET": CHILDREN, "MODES_PASSWORD": PASSWORD,
               "MODES_LISTEN": APP, "STATE_DIRECTORY": "/tmp"}
        self.prox.run("cd /tmp && tar xzf /root/python.tgz && tar xzf /root/app.tgz && rm /root/*.tgz")
        self.prox.run(" ".join(f"export {k}={v};" for k, v in env.items())
                      + " (/tmp/python/bin/python3.11 -B /tmp/app/server.py >/tmp/app.log 2>&1 &); sleep 4")

    def api(self, path: str, body: dict | None = None) -> dict:
        """The app, as the parent uses it."""
        out = self.prox.run(f"/root/api.py {path}" + (f" '{json.dumps(body)}'" if body is not None else ""))
        if not out.startswith("{"):
            raise RuntimeError(out + self.prox.run("tail -5 /tmp/app.log"))
        return json.loads(out)

    def send(self) -> None:
        """Send the list now instead of at the next full minute."""
        self.router.run(self.send_list.removeprefix("* * * * * "))

    # What a device sees.
    def ip(self, device: str) -> str:
        out = self.devices[device].run("ip -4 addr show dev eth0")
        found = re.search(r"inet ([\d.]+)", out)
        return found[1] if found else "none"

    def lookup(self, device: str, name: str, server: str = ADGUARD) -> str:
        out = self.devices[device].run(f"nslookup -type=a {name} {server}")
        if "0.0.0.0" in out:
            return "blocked"
        if OPEN in out:
            return "open"
        return "no answer" if "timed out" in out else out

    def seen_as(self, name: str) -> set[str]:
        log = self.adguard(f"querylog?limit=500&search={name}")["data"]
        return {e["client"] for e in log if e["question"]["name"] == name}


def identity(net: Net, tag: str) -> dict[str, tuple[str, set[str], str]]:
    """Per device: own address, address AdGuard logs, address the app sees."""
    result = {}
    for device in MACS:
        name = f"{tag}-{device}.example"
        answer = net.lookup(device, name)
        page = net.devices[device].run(f"uclient-fetch -q -T 5 -O - http://{APP}:8080/cgi-bin/address")
        result[device] = (net.ip(device), net.seen_as(name), page)
        print(f"  {device}: address {net.ip(device)}, lookup {answer}, "
              f"AdGuard sees {net.seen_as(name) or 'nothing'}, app sees {page or 'nothing'}", flush=True)
    return result


def main() -> int:
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: ./devices.py IMAGE [SEED]")
    image = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="vmnet-", dir=agh.STATE) as tmp:
        net = None
        try:
            net = Net(Path(tmp), image)
            run(net)
            any_order(net, int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10**6))
            stopped_anywhere(net)
            bad_days(net)
        finally:
            if net:
                net.close()
    print(f"\n{failures} failed")
    return 1 if failures else 0


def run(net: Net) -> None:
    router = net.router
    print("\n1. The network as it is today")
    seen = identity(net, "today")
    check("AdGuard sees every device as the router", all(s[1] == {ROUTER} for s in seen.values()))
    check("so does a web page on the app's machine", all(s[2] == ROUTER for s in seen.values()))
    v6 = net.devices["tablet"].run("ifstatus lan6 | jsonfilter -e '@[\"dns-server\"][*]'")
    print(f"  the router also offers itself for DNS over IPv6: {v6 or 'no'}")

    print("\n2. dnsmasq adds the device's MAC and address to forwarded lookups")
    router.run("printf 'add-mac\\nadd-subnet=32\\n' >> /etc/dnsmasq.conf; service dnsmasq restart; sleep 2")
    seen = identity(net, "tagged")
    check("AdGuard ignores it", all(s[1] == {ROUTER} for s in seen.values()))
    router.run("sed -i '/^add-/d' /etc/dnsmasq.conf; service dnsmasq restart; sleep 2")

    # It must know the setup page's name, before the router is changed.
    net.start_app()
    other_server(net)
    change = f"sh /root/apply.sh {ADGUARD} {APP} {CHILDREN}"
    print("\n3. Router change with mistakes, then without the route on AdGuard")
    for wrong in (f"192.168.10.300 {APP} {CHILDREN}", f"{ADGUARD} {APP} 192.168.20.0", f"{ADGUARD} {APP} 192.168.20.0/240",
                  f"{ADGUARD} {APP} 192.168.30.0/24", f"192.168.10.77 {APP} {CHILDREN}", f"{ADGUARD} {APP}",
                  f"192.168.10.78 {APP} {CHILDREN}", f"{APP} {ADGUARD} {CHILDREN}"):  # another DNS server; the two mixed up
        out = router.run(f"sh /root/apply.sh {wrong}; echo exit $?; uci changes; ls /etc/apply-unconfirmed")
        check(f"refused: {wrong}", "exit 1" in out and "applied" not in out and (OTHER not in wrong or "does not say" in out), out.splitlines()[0])
    print("  " + router.run(change).replace("\n", "\n  "))
    out = router.run(change)
    check("a second time before it is confirmed: refused", "still waits" in out, out)
    time.sleep(8)
    identity(net, "noroute")
    check("lookups fail", net.lookup("tablet", "noroute2.example") == "no answer")
    out = router.run("sh /root/apply.sh confirm")
    check("and it cannot be confirmed", "NOT confirmed" in out, out)
    time.sleep(45)
    seen = identity(net, "undone")
    check("the router put the old settings back", all(s[1] == {ROUTER} for s in seen.values()))
    left = "ls /etc/apply-unconfirmed /etc/init.d/apply-undo /etc/rc.d/*apply-undo 2>/dev/null"
    time.sleep(10)
    check("and keeps nothing for its next start", router.run(left) == "", router.run(left))

    print("\n   The same, and the power goes before the time is up")
    settings = "cat /etc/config/firewall /etc/config/dhcp | md5sum"
    was = router.run(settings)
    router.run(change)
    router.run("sync")  # the hard case: the new ones have reached the disk
    check("the new settings are on the disk", router.run(settings) != was)
    router.run(change)  # in a panic, before pulling the plug
    router.power_cut()
    time.sleep(15)
    check("it starts with the old settings", router.run(settings) == was)
    seen = identity(net, "powercut")
    check("the devices can open sites", all(s[1] == {ROUTER} for s in seen.values()), seen)
    check("and keeps nothing for its next start", router.run(left) == "", router.run(left))

    print("\n4. The route first, then the router change, confirmed")
    net.prox.run(f"ip route add {CHILDREN} via {ROUTER}")
    seen = identity(net, "routeonly")
    check("the route alone changes nothing", all(s[1] == {ROUTER} for s in seen.values()))
    router.run(change + "; nslookup -type=a own.example 127.0.0.1")
    time.sleep(8)
    out = router.run("sh /root/apply.sh confirm; grep 'dport=53 ' /proc/net/nf_conntrack")
    check("it cannot be confirmed before a device had an answer", "no device has had an answer" in out, out)
    net.lookup("tablet", "first.example")
    out = router.run("sh /root/apply.sh confirm")
    check("then it can", "the new settings stay" in out, out)
    kept = router.run("cat /etc/sysupgrade.conf")
    check("a firmware upgrade keeps the script", "/root/apply.sh" in kept, kept)
    check("nothing is kept for the next start", router.run(left) == "", router.run(left))
    was = router.run(settings)
    router.power_cut()
    check("a power cut right after that keeps the new settings", router.run(settings) == was)
    time.sleep(50)
    seen = identity(net, "changed")
    check("AdGuard sees each device's own address", all(s[1] == {s[0]} for s in seen.values()))
    check("so does a web page on the app's machine", all(s[2] == s[0] for s in seen.values()))
    net.lookup("tablet", "bypass.example", "8.8.8.8")
    check("a lookup sent to 8.8.8.8 still lands in AdGuard, as the device",
          net.seen_as("bypass.example") == {net.ip("tablet")}, net.seen_as("bypass.example"))
    net.devices["tablet"].run("ifup lan6; sleep 6")
    v6 = net.devices["tablet"].run("ifstatus lan6 | jsonfilter -e '@[\"dns-server\"][*]'")
    check("the router no longer offers itself for DNS over IPv6", v6 == "", v6)
    for server in ("fd12:3456:789a::1", "2001:4860:4860::8888"):
        net.devices["tablet"].run(f"nslookup -type=a over6.example {server}")
    check("a lookup over IPv6 anyway is refused", net.seen_as("over6.example") == set(), net.seen_as("over6.example"))
    net.devices["tablet"].run("nslookup -type=a direct.example 192.168.20.1")
    check("so is a lookup sent to the router", net.seen_as("direct.example") == {net.ip("tablet")})

    print("\n5. The router sends its device list from Scheduled Tasks")
    router.run(f"mkdir -p /etc/crontabs; echo '{net.send_list}' > /etc/crontabs/root; service cron restart")
    time.sleep(65)
    state = net.api("/api/state")
    router.run("rm /etc/crontabs/root; service cron restart")
    listed = {d["mac"]: d["ip"] for d in state["strangers"]}
    check("the app lists both devices within a minute, and nothing else",
          listed == {mac: net.ip(d) for d, mac in MACS.items()}, listed)
    forged = net.devices["laptop"].run(f"uclient-fetch -O - --post-data='{{}}' http://{APP}/router/devices")
    check("a list sent by a child's device is refused", "403" in forged, forged)

    print("\n6. Devices nobody set up, then pairing")
    for device in MACS:
        check(f"unpaired {device}: AdGuard's own settings, as before the app",
              tuple(net.lookup(device, n) for n in ("www.khanacademy.org", "games.example", "tiktok.com"))
              == ("open", "open", "blocked"))
    net.api("/api/modes", {"changes": [{"mac": "others", "mode": "study"}]})
    for device in MACS:
        check(f"unpaired {device}, Everything else on study: only the list",
              (net.lookup(device, "www.khanacademy.org"), net.lookup(device, "games.example"))
              == ("open", "blocked"))
    own = router.run("nslookup -type=a 0.openwrt.pool.ntp.org 127.0.0.1")
    check("the router's own lookups are not held to the list", OPEN in own, own)
    laptop = net.devices["laptop"]
    laptop.run(f"echo nameserver {ADGUARD} > /tmp/resolv.conf")
    page = laptop.run(f"uclient-fetch -q -T 5 -O - http://{SETUP_NAME}/")
    check("an unpaired device can open the setup page by name", "Set up this device" in page)
    code = net.api("/api/pairing/start", {"go": 1})["pairing"]["code"]
    claim = laptop.run("uclient-fetch -q -T 5 -O - --header='Content-Type: application/json' "
                       f"--post-data='{{\"code\":\"{code}\"}}' http://{SETUP_NAME}/api/claim")
    found = net.api("/api/state")["pairing"]
    check("the code names the laptop", found["mac"] == MACS["laptop"], f"{claim} {found['mac']}")
    for device in ("laptop", "tablet"):
        net.api("/api/devices/put", {"mac": MACS[device], "name": device})

    def expect(modes: dict[str, str]) -> None:
        want = {"study": ("open", "blocked", "blocked"), "adguard": ("open", "open", "blocked"),
                "adguard-off": ("open", "open", "open")}
        for device, mode in modes.items():
            got = tuple(net.lookup(device, n) for n in ("www.khanacademy.org", "games.example", "tiktok.com"))
            check(f"{device} on {mode}: Khan Academy, a game, TikTok", got == want[mode], ", ".join(got))

    for modes in ({"tablet": "study", "laptop": "adguard-off"}, {"tablet": "adguard", "laptop": "study"},
                  {"tablet": "adguard-off", "laptop": "adguard"}):
        net.api("/api/modes", {"changes": [{"mac": MACS[d], "mode": m} for d, m in modes.items()]})
        expect(modes)
    own = laptop.run(f"uclient-fetch -q -T 5 -O - http://{SETUP_NAME}/api/device")
    check("the laptop's own page shows its mode", '"id": "adguard"' in own, own)

    print("\n7. A device changes its address, then its MAC (tablet has no filter)")
    tablet = net.devices["tablet"]
    old = net.ip("tablet")
    tablet.run("uci set network.lan.proto=static; uci set network.lan.ipaddr=192.168.20.60; "
               "uci set network.lan.netmask=255.255.255.0; uci set network.lan.gateway=192.168.20.1; "
               "uci commit; service network restart; sleep 6")
    check("a hand-set address follows Everything else", net.lookup("tablet", "games.example") == "blocked",
          f"{old} -> {net.ip('tablet')}")
    net.send()
    check("after the router's next list it has its own mode again",
          net.lookup("tablet", "games.example") == "open")
    tablet.run("uci set network.lan.proto=dhcp; uci delete network.lan.ipaddr; "
               "uci set network.card.macaddr=02:00:00:00:02:99; uci commit; service network restart; sleep 8")
    net.send()
    check("a new MAC address counts as an unknown device",
          net.lookup("tablet", "games.example") == "blocked", net.ip("tablet"))

    print("\n8. The app stops")
    net.prox.run("killall python3.11")
    expect({"laptop": "adguard"})

    print("\n9. The router change is undone")
    out = router.run("sh /root/apply.sh undo")
    check("it says that the profiles then do nothing", "No profile in the app has any effect" in out and "But" not in out, out)
    time.sleep(8)
    seen = identity(net, "back")
    check("AdGuard sees every device as the router again", all(s[1] == {ROUTER} for s in seen.values()), out)
    check("and there is nothing more to undo", "nothing to undo" in router.run("sh /root/apply.sh undo"))


# What is stored, without changes that uci has not saved: those are gone after a restart.
SHOW = "mv /tmp/.uci /tmp/pending 2>/dev/null; (uci show firewall; uci show dhcp) | md5sum; rm -rf /tmp/.uci; mv /tmp/pending /tmp/.uci 2>/dev/null; true"
LOADED = "nft list chain inet fw4 srcnat_wan; uci show firewall.keepadguard; grep dport=53 /proc/net/nf_conntrack | tail -n 6; logread | tail -n 30"
OTHER = "192.168.10.78"  # a DNS server that is not AdGuard
PLACES = {"A": ADGUARD, "B": "192.168.10.5"}  # AdGuard's address, and the one it moves to
CHANGES = {name: f"{ip} {APP} {CHILDREN}" for name, ip in PLACES.items()}
# In the web interface: Apply unchecked, and Save & Apply that nobody confirms.
LUCI = """session=$(ubus call session create '{"timeout":600}' | jsonfilter -e '@.ubus_rpc_session')
ubus call session grant "{\\"ubus_rpc_session\\":\\"$session\\",\\"scope\\":\\"uci\\",\\"objects\\":[[\\"*\\",\\"read\\"],[\\"*\\",\\"write\\"]]}"
ubus call uci set "{\\"ubus_rpc_session\\":\\"$session\\",\\"config\\":\\"system\\",\\"section\\":\\"@system[0]\\",\\"values\\":{\\"notes\\":\\"$session\\"}}"
ubus call uci apply "{\\"ubus_rpc_session\\":\\"$session\\",\\"rollback\\":$1,\\"timeout\\":20}"
"""


def other_server(net: Net) -> None:
    net.prox.run(f"ip addr add {OTHER}/24 dev eth0; (dnsmasq -k -C /dev/null -p 5399 -a {OTHER} -z -R -h --address=/#/{OPEN} >/dev/null 2>&1 &); "
                 "nft add table ip other; nft 'add chain ip other pre { type nat hook prerouting priority -100; }'; "
                 f"nft add rule ip other pre ip daddr {OTHER} udp dport 53 dnat to {OTHER}:5399")
    check("(the other DNS server answers)", OPEN in (out := net.router.run(f"nslookup -type=a x.example {OTHER}")), out)


def move(net: Net, place: str) -> None:
    net.prox.run(f"for ip in {' '.join(PLACES.values())}; do ip addr del $ip/24 dev eth0; done 2>/dev/null; "
                 f"for ip in {PLACES[place]} {APP}; do ip addr add $ip/24 dev eth0 2>/dev/null; done; ip route add default via 192.168.10.1 2>/dev/null; "
                 f"ip route add {CHILDREN} via {ROUTER} 2>/dev/null")


def works(net: Net, tag: str, changed: bool | None = None, tries: int = 8) -> bool:
    """Can a device look something up, and the router itself? With `changed`, does
    AdGuard see the device itself, or the router? A reload takes a few seconds."""
    laptop = net.devices["laptop"]
    for attempt in range(tries):
        if attempt:
            time.sleep(1)
        name = f"{tag}-{time.monotonic_ns()}.example"
        if all(OPEN in vm.run(f"nslookup -timeout=2 -retry=1 -type=a {name} {server}")
               for vm, server in ((laptop, "8.8.8.8"), (net.router, "127.0.0.1"))) \
                and (changed is None or (net.ip("laptop") in net.seen_as(name)) == changed):
            return True
    return False


def any_order(net: Net, seed: int, steps: int = 90) -> None:
    """What each command must do in every state it can meet, while AdGuard moves and
    someone uses the web interface. A state is which settings the router has, and
    the address they send DNS to."""
    print(f"\n10. The router's commands in any order (seed {seed})")
    router, rng = net.router, random.Random(seed)
    router.run("sed 's/^seconds=.*/seconds=20/' /root/apply.sh > /root/quick.sh")
    router.run(f"cat > /root/luci.sh <<'EOF'\n{LUCI}EOF")
    place, waits, since, story, met = "A", None, 0.0, [], set()
    now = ("undone" if router.run("uci -q get firewall.dns6") else "first", "A")
    looks, bad = {}, ""
    for _ in range(steps):
        late = waits and time.monotonic() - since > 12  # too near the end of its time to say what happens
        what = "wait" if late else rng.choice(("A", "A", "B", "B", "confirm", "confirm", "confirm", "undo", "undo", "wait", "power cut",
                                               "AdGuard moves", *(("unchecked", "rpcd restarts") if waits else ("unticked",) if now[0] == "changed" else ())))
        met.add((what, now, waits, place))
        want = ""
        if what in CHANGES:
            out = router.run(f"sh /root/quick.sh {CHANGES[what]}")
            if place != what:
                want = "nothing was changed"
            elif waits:
                want = "still waits"
            elif now == ("changed", what):
                want = "already has"
            else:
                want, waits, since, now = "applied", now, time.monotonic(), ("changed", what)
        elif what == "confirm":
            out = router.run("sh /root/quick.sh confirm")
            if waits and place == now[1]:
                want, waits = "the new settings stay", None
            else:
                want = "NOT confirmed" if waits else "nothing to confirm"
        elif what == "undo":
            out = router.run("sh /root/quick.sh undo")
            if waits:
                want, now, waits = "before the last change", waits, None
            elif now[0] == "changed":
                want, now = "one device again", ("undone", now[1])
            else:
                want = "nothing to undo"
            if want != "nothing to undo" and ("But AdGuard does not answer" in out) == (now[1] == place):
                bad = f"AdGuard at {place}, settings {now}, and it says {out}"
        elif what == "AdGuard moves":
            place = "B" if place == "A" else "A"
            move(net, place)
            out = ""
        elif what in ("unchecked", "rpcd restarts"):  # the router's own way back is gone
            out = router.run("sh /root/luci.sh false >/dev/null" if what == "unchecked" else "service rpcd restart; sleep 1")
        elif what == "unticked":  # in the web interface; the next run ticks them again
            if place != now[1]:
                continue
            router.run("uci set firewall.@redirect[0].enabled=0; uci set firewall.keepadguard.enabled=0; uci commit firewall; service firewall restart")
            out, want = router.run(f"sh /root/quick.sh {CHANGES[place]}"), "applied"
            works(net, "tick", True)
            out += router.run("sh /root/quick.sh confirm")
        else:
            if what == "wait":
                time.sleep(40)
            else:
                router.run("sync")
                router.power_cut()
                time.sleep(12)
            out, now, waits = "", waits or now, None
        story.append(what)
        got = router.run(SHOW)
        if bad:
            pass
        elif want not in out or looks.setdefault(now, got) != got or list(looks.values()).count(got) > 1:
            bad = f"not the settings of {now}, or not the words: {out}; {router.run('uci show firewall; uci show dhcp') if want in out else ''}"
        elif (fine := works(net, "walk", now[0] == "changed", 8 if now[1] == place else 1)) != (now[1] == place):
            bad = f"settings {now}, AdGuard at {place}: devices {'can' if fine else 'cannot'} look names up"
        if bad:
            break
    check(f"each does what it should ({len(story)} steps, {len(met)} situations)", not bad, f"{story}: {bad}" if bad else len(looks))

    print("   undo, just when something else puts settings back")
    time.sleep(40)
    move(net, "A")

    def at_a() -> str:
        router.run(f"sh /root/quick.sh {CHANGES['A']}")
        for _ in range(4):
            works(net, "a", True)
            if "stay" in (out := router.run("sh /root/quick.sh confirm")):
                return router.run(SHOW)
        raise RuntimeError(f"{out}\n{router.run(LOADED)}")

    changed = at_a()
    router.run("sh /root/quick.sh undo")
    undone = router.run(SHOW)
    at_a()
    out = router.run("sh /root/luci.sh true; uci get system.@system[0].notes")
    router.run("sh /root/quick.sh undo")
    time.sleep(30)
    check("a change that waits in the web interface", router.run(SHOW) == undone and works(net, "luci", False), out)
    net.prox.run(f"ip addr add {PLACES['B']}/24 dev eth0")
    for after in (19, 20, 29, 30, 31):
        at_a()
        out = router.run(f"sh /root/quick.sh {CHANGES['B']}; sleep {after}; sh /root/quick.sh undo", 90)
        time.sleep(14)
        want = changed if "before the last change" in out else undone if "one device again" in out else ""
        check(f"its own way back, after {after} of 20 and 30 seconds", router.run(SHOW) == want and works(net, "race", want == changed), out)


def stopped_anywhere(net: Net) -> None:
    """Stop apply.sh after each of its lines: devices must keep looking names up, the
    old settings must come back by themselves, and the next run must work."""
    print("\n11. The router's script stopped after any of its lines")
    router = net.router
    lines = (ROUTER_FILES / "apply.sh").read_text().splitlines()

    def between(start: str, end: str) -> list[int]:
        a = next(i for i, x in enumerate(lines) if x.startswith(start))
        b = next(i for i, x in enumerate(lines) if i > a and x.startswith(end))
        inside, found = False, []
        for i in range(a, b):
            inside = (inside or "<<END" in lines[i]) and lines[i] != "END"
            if not inside and not re.match(r"put |refuse|keep_address|#|$|\s+put ", lines[i]):
                found.append(i + 1)
        return found

    # Its background part runs on after a stop, as it should; it is not the script.
    background = range(lines.index("        sleep $((seconds + 10))") + 1, next(i for i, x in enumerate(lines) if x.startswith("    ) </dev/null")) + 1)
    applying = [*(n for n in between("guard() {", "put_back() {") if n not in background), *between("session=$(ubus call session create", "echo \"First open")]
    undoing = [*between("put_back() {", "lock() {"), *between("undo)", "esac")[1:-2]]
    router.run("sed 's/^seconds=.*/seconds=10/; s/seconds + 10/seconds + 3/' /root/apply.sh > /root/quick.sh")
    # AdGuard answers at both addresses here, so that every state works.
    move(net, "A")
    net.prox.run(f"ip addr add {PLACES['B']}/24 dev eth0")

    def quick(what: str) -> str:
        return router.run(f"sh /root/quick.sh {what}")

    def confirmed(name: str) -> str:
        router.run("while [ -d /etc/apply-unconfirmed ]; do sleep 1; done")
        out = quick(CHANGES[name])
        until = time.monotonic() + 9
        while "already" not in out and "stay" not in out:  # as anyone would, until the new rules have loaded
            if time.monotonic() > until:
                raise RuntimeError(f"{out}\n{net.router.run(LOADED)}")
            works(net, "confirm", True, 1)
            out += quick("confirm")
        return router.run(SHOW)

    at = {"A": confirmed("A"), "B": confirmed("B")}
    quick("undo")
    undone = {"B": router.run(SHOW)}
    confirmed("A")
    quick("undo")
    undone["A"] = router.run(SHOW)

    def stop_at(line: int, what: str) -> bool:
        """False where a stop cannot be put."""
        router.run(f"sed '{line}a kill -9 $$' /root/quick.sh > /root/stopped.sh")
        if router.run("sh -n /root/stopped.sh && echo fine") != "fine":
            return False
        router.run(f"sh /root/stopped.sh {what}; true")
        return True

    def round_of(title: str, what: str, places: list[int], begin: object, wait: object, allowed: set[str], again: str, ends: set[str],
                 dead: bool = False) -> None:
        """`dead`: no device can look names up until the script has been run again."""
        bad, tried = "", 0
        for line in places:
            begin()
            if not stop_at(line, what):
                continue
            tried += 1
            wait()
            where = f"after line {line} ({lines[line - 1].strip()})"
            if (got := router.run(SHOW)) not in allowed:
                bad = f"{where}: other settings"
            elif not dead and not works(net, "stopped", got in at.values()):
                bad = f"{where}: no device can look names up, or AdGuard sees it wrongly"
            elif left := router.run("ls -d /etc/apply-unconfirmed 2>/dev/null"):
                bad = f"{where}: {left} is still there"
            else:
                out = quick(again)
                if again != "undo":
                    out += quick("undo")
                if (got := router.run(SHOW)) not in ends or not works(net, "again", got in at.values()):
                    bad = f"{where}: the next run says {out}"
                elif left := router.run("uci changes"):
                    bad = f"{where}: not saved after the next run: {left}"
            if bad:
                break
        check(f"{title}: {tried} places", not bad and tried > 4, bad or tried)

    alone = lambda: time.sleep(16)

    def power() -> None:
        router.power_cut()
        time.sleep(12)

    def b_waits() -> None:
        confirmed("A")
        quick(CHANGES["B"])

    round_of("a change", CHANGES["B"], applying, lambda: confirmed("A"), alone, {at["A"]}, CHANGES["B"], {at["A"]})
    round_of("a change, then the power goes", CHANGES["B"], applying, lambda: (confirmed("A"), quick("undo")), power, {undone["A"]},
             CHANGES["B"], {undone["A"]})
    round_of("confirm", "confirm", [*between("unguard() {", "lock() {"), *between("confirm)", "undo)")[1:-2]], lambda: (b_waits(), works(net, "w", True)),
             alone, {at["A"], at["B"]}, CHANGES["B"], {at["A"], undone["B"]})

    # What undo is for: the new settings do not work.
    second, route = f"{PLACES['B']}/24 dev eth0", f"{CHILDREN} via {ROUTER}"

    def b_waits_dead() -> None:
        net.prox.run(f"ip addr add {second} 2>/dev/null")
        b_waits()
        net.prox.run(f"ip addr del {second}")

    def no_route() -> None:
        net.prox.run(f"ip route add {route} 2>/dev/null; ip addr add {second} 2>/dev/null")
        confirmed("B")
        net.prox.run(f"ip route del {route}")

    round_of("undo while a dead change waits", "undo", undoing, b_waits_dead, alone, {at["A"]}, "undo", {undone["A"]})
    round_of("the same, then the power goes", "undo", undoing, b_waits_dead, power, {at["A"]}, "undo", {undone["A"]})
    round_of("undo once the route is lost", "undo", undoing, no_route, lambda: None, {at["B"], undone["B"]}, "undo", {undone["B"]}, dead=True)
    round_of("the same, then the power goes", "undo", undoing, no_route, power, {at["B"], undone["B"]}, "undo", {undone["B"]}, dead=True)


def bad_days(net: Net) -> None:
    """The router is unwell already when someone runs undo, or follows the guide."""
    print("\n12. A router that is already in trouble")
    router = net.router
    quick = lambda what: router.run(f"sh /root/quick.sh {what}; echo exit $?")
    router.run("while [ -d /etc/apply-unconfirmed ]; do sleep 1; done; sed 's/^seconds=.*/seconds=20/' /root/apply.sh > /root/quick.sh")
    move(net, "A")
    # Room for the script itself, and no more.
    fill, free = "dd if=/dev/zero of=/root/full bs=1k 2>/dev/null; sync; df /root | tail -n 1", "rm -f /root/full; sync"

    def changed() -> str:
        quick(CHANGES["A"])
        works(net, "bad", True)
        out = quick("confirm")
        check("(changed and confirmed)", "stay" in out, f"{out}\n{router.run(LOADED)}")
        return router.run(SHOW)

    new = changed()
    print("  " + router.run(fill))
    out = quick("undo")
    check("storage full: undo changes nothing and says why", "cannot save" in out and "exit 1" in out and router.run(SHOW) == new and works(net, "full", True), out)
    router.run(free)
    out = quick("undo")
    old = router.run(SHOW)
    check("and works once there is room", "one device again" in out and works(net, "room", False), out)

    quick(CHANGES["A"])
    router.run(fill)
    out = quick("undo")
    check("storage full while a change waits: undo puts the old settings back", "before the last change" in out and router.run(SHOW) == old and works(net, "full2", False), out)
    router.run(free)
    quick(CHANGES["A"])
    router.run(fill)
    time.sleep(40)
    check("or they come back by themselves", router.run(SHOW) == old and works(net, "full3", False), router.run("ls /etc/apply-unconfirmed"))
    router.run(free)
    # Not with a power cut: OpenWrt starts read-only when its storage is full, so
    # nothing can put anything back. apply.sh does not begin without room.
    router.run(fill)
    out = quick(CHANGES["A"])
    check("storage full before a change: it does not begin", "applied" not in out and router.run(SHOW) == old and works(net, "full4", False), out)
    router.run(free)

    # uci does not say when it could not write all of a file.
    bad, said = "", set()
    for room in (0, 4, 8, 12, 16, 20, 24):
        if router.run(SHOW) != new:
            changed()
        router.run(f"used=$(df -k /tmp | awk 'NR == 2 {{ print $3 }}'); mount -o remount,size=$((used + {room}))k /tmp")
        out = quick("undo")
        router.run("mount -o remount,size=50% /tmp")
        got = router.run(SHOW)
        said.add("undone" if "one device again" in out else "not")
        if got != (old if "one device again" in out else new) or ("one device again" not in out and "cannot save" not in out):
            bad = f"{room} KB: {out}; {router.run('uci show firewall | tail -n 3')}"
            break
        quick("undo")
        if router.run(SHOW) != old or not works(net, "memory", False):
            bad = f"{room} KB, and then with room again: {router.run('uci show firewall | tail -n 3')}"
            break
    check("memory nearly full: undo does all of it, or nothing and says so", not bad and len(said) == 2, bad or said)

    changed()
    router.run("cp /etc/config/firewall /root/good; printf \"config rule\\n\\toption name 'Dad's rule\\n\" >> /etc/config/firewall")
    out = quick("undo")
    check("a damaged settings file: undo leaves the working firewall alone", "have a mistake" in out and "exit 1" in out and works(net, "hurt", True), out)
    router.run("cp /root/good /etc/config/firewall")

    quick(CHANGES["B"])  # refused, AdGuard is not there
    router.run("uci set firewall.keepapp.name=x; uci commit firewall")
    quick(CHANGES["A"])
    out = quick("undo")
    check("undone to settings that need the route too: it says to run undo again", "once more" in out, out)
    out = quick("undo")
    check("which then takes them out", "one device again" in out and works(net, "twice", False), out)

    router.run("uci add firewall redirect; uci set firewall.@redirect[-1].name=Game; uci set firewall.@redirect[-1].src=wan; uci set firewall.@redirect[-1].src_dport=9999; "
               "uci set firewall.@redirect[-1].dest_ip=192.168.20.50; uci reorder firewall.@redirect[-1]=0; uci commit firewall")
    out = quick("undo")
    check("another port forward at the top is not taken for AdGuard", "nothing to undo" in out and "But" not in out, out)
    router.run("uci delete firewall.@redirect[0]; uci commit firewall")

    other_server(net)
    net.prox.run(f"killall AdGuardHome; ip addr del {ADGUARD}/24 dev eth0; ip addr add {APP}/24 dev eth0; ip addr add {OTHER}/24 dev eth0; ip route add default via 192.168.10.1")
    router.run(f"uci set firewall.@redirect[0].dest_ip={OTHER}; for i in $(seq 0 40); do [ \"$(uci -q get firewall.@rule[$i].name)\" = 'Block All Other DNS from LAN' ] && uci set firewall.@rule[$i].enabled=0; done; "
               "uci commit firewall; reload_config; sleep 6")
    check("AdGuard's machine is gone: the guide's last step gives internet without it", net.lookup("tablet", "gone.example") == "open", net.lookup("tablet", "gone.example"))


if __name__ == "__main__":
    sys.exit(main())
