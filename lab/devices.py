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

    ./devices.py IMAGE

IMAGE is openwrt-24.10.0-x86-64-generic-squashfs-combined.img, unpacked, from
https://downloads.openwrt.org/releases/24.10.0/targets/x86/64/
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import bcrypt

import agh
from profiles import RULES
from vmnet import VM, Hub

ADGUARD, APP, ROUTER = "192.168.10.2", "192.168.10.3", "192.168.10.4"
CHILDREN = "192.168.20.0/24"
LAB = Path(__file__).resolve().parent
ROUTER_FILES = LAB.parent / "router"
APP_FILES = LAB.parent / "app"
PYTHON = "cpython-3.11-linux-x86_64-musl"  # OpenWrt's C library, and Debian 12's Python version
PASSWORD = "a password for the lab"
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
        tar.add(APP_FILES, "app", filter=lambda i: None if "__pycache__" in i.name else i)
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
                          ["127.0.0.1:5355"], Path("/root/list.txt"))
        conf["http"]["address"] = "127.0.0.1:3000"
        conf["dns"]["bind_hosts"] = ["0.0.0.0"]
        conf["filters"] = conf["filters"][1:]
        # These two ask servers on the internet.
        conf["filtering"] |= {"parental_enabled": False, "safebrowsing_enabled": False}
        conf["filtering"]["blocked_services"] = {"schedule": {"time_zone": "UTC"}, "ids": ["tiktok"]}
        rules = RULES + f"||{SETUP_NAME}^$dnsrewrite=NOERROR;A;{APP}\n"
        prox = {"/tmp/agh/AdGuardHome": agh.install()[0].read_bytes(),
                "/tmp/agh/AdGuardHome.yaml": json.dumps(conf), "/root/list.txt": rules,
                f"/tmp/agh/data/filters/{agh.WHITELIST_ID}.txt": rules,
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
        hashed = subprocess.run([sys.executable, "-B", "-c", "import server, sys; print(server.hash_password(sys.argv[1]))",
                                 PASSWORD], cwd=APP_FILES, capture_output=True, text=True, check=True).stdout.strip()
        env = {"ADGUARD_URL": "http://127.0.0.1:3000", "ADGUARD_USER": "lab", "ADGUARD_PASSWORD": "lab",
               "ROUTER_IP": ROUTER, "CHILDREN_NET": CHILDREN, "MODES_PASSWORD_HASH": hashed,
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
    if len(sys.argv) != 2:
        sys.exit("usage: ./devices.py IMAGE")
    image = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="vmnet-", dir=agh.STATE) as tmp:
        net = None
        try:
            net = Net(Path(tmp), image)
            run(net)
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

    change = f"sh /root/apply.sh {ADGUARD} {APP} {CHILDREN}"
    print("\n3. Router change without the route on AdGuard, not confirmed")
    print("  " + router.run(change).replace("\n", "\n  "))
    time.sleep(8)
    identity(net, "noroute")
    check("lookups fail", net.lookup("tablet", "noroute2.example") == "no answer")
    time.sleep(45)
    seen = identity(net, "undone")
    check("the router put the old settings back", all(s[1] == {ROUTER} for s in seen.values()))

    print("\n4. The route first, then the router change, confirmed")
    net.prox.run(f"ip route add {CHILDREN} via {ROUTER}")
    seen = identity(net, "routeonly")
    check("the route alone changes nothing", all(s[1] == {ROUTER} for s in seen.values()))
    router.run(change)
    time.sleep(8)
    print("  " + router.run("sh /root/apply.sh confirm"))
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
    net.devices["tablet"].run("nslookup -type=a over6.example fd12:3456:789a::1")
    print(f"  a lookup sent to the router's IPv6 address anyway is seen as {net.seen_as('over6.example')}")
    net.devices["tablet"].run("nslookup -type=a direct.example 192.168.20.1")
    check("so is a lookup sent to the router", net.seen_as("direct.example") == {net.ip("tablet")})

    print("\n5. The router sends its device list from Scheduled Tasks")
    net.start_app()
    router.run(f"mkdir -p /etc/crontabs; echo '{net.send_list}' > /etc/crontabs/root; service cron restart")
    time.sleep(65)
    state = net.api("/api/state")
    router.run("rm /etc/crontabs/root; service cron restart")
    listed = {d["mac"]: d["ip"] for d in state["strangers"]}
    check("the app lists both devices within a minute, and nothing else",
          listed == {mac: net.ip(d) for d, mac in MACS.items()}, listed)
    forged = net.devices["laptop"].run(f"uclient-fetch -O - --post-data='{{}}' http://{APP}/router/devices")
    check("a list sent by a child's device is refused", "403" in forged, forged)

    print("\n6. Strict default for every device, then pairing")
    for device in MACS:
        check(f"unpaired {device}: only the list",
              (net.lookup(device, "www.khanacademy.org"), net.lookup(device, "games.example"))
              == ("open", "blocked"))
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
        want = {"study": ("open", "blocked", "blocked"), "kid": ("open", "open", "blocked"),
                "off": ("open", "open", "open")}
        for device, mode in modes.items():
            got = tuple(net.lookup(device, n) for n in ("www.khanacademy.org", "games.example", "tiktok.com"))
            check(f"{device} in {mode}: Khan Academy, a game, TikTok", got == want[mode], ", ".join(got))

    for modes in ({"tablet": "study", "laptop": "off"}, {"tablet": "kid", "laptop": "study"},
                  {"tablet": "off", "laptop": "kid"}):
        net.api("/api/modes", {"changes": [{"mac": MACS[d], "mode": m} for d, m in modes.items()]})
        expect(modes)
    own = laptop.run(f"uclient-fetch -q -T 5 -O - http://{SETUP_NAME}/api/device")
    check("the laptop's own page shows its mode", '"mode": "kid"' in own, own)

    print("\n7. A device changes its address, then its MAC (tablet is on off)")
    tablet = net.devices["tablet"]
    old = net.ip("tablet")
    tablet.run("uci set network.lan.proto=static; uci set network.lan.ipaddr=192.168.20.60; "
               "uci set network.lan.netmask=255.255.255.0; uci set network.lan.gateway=192.168.20.1; "
               "uci commit; service network restart; sleep 6")
    check("a hand-set address gets the strict default", net.lookup("tablet", "games.example") == "blocked",
          f"{old} -> {net.ip('tablet')}")
    net.send()
    check("after the router's next list it has its own mode again",
          net.lookup("tablet", "games.example") == "open")
    tablet.run("uci set network.lan.proto=dhcp; uci delete network.lan.ipaddr; "
               "uci set network.card.macaddr=02:00:00:00:02:99; uci commit; service network restart; sleep 8")
    net.send()
    check("a new MAC address counts as an unknown device, strict default",
          net.lookup("tablet", "games.example") == "blocked", net.ip("tablet"))

    print("\n8. The app stops")
    net.prox.run("killall python3.11")
    expect({"laptop": "kid"})


if __name__ == "__main__":
    sys.exit(main())
