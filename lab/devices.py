#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Can AdGuard and a profile app outside the children's router tell the devices
behind it apart, and can each device have its own mode?

Runs a private copy of such a network in virtual machines (vmnet.py): the router
set up by router/apply.sh, AdGuard and the app's web server, and two devices.
lab/router/ holds the router's settings before the change.

    ./devices.py IMAGE

IMAGE is openwrt-24.10.0-x86-64-generic-squashfs-combined.img, unpacked, from
https://downloads.openwrt.org/releases/24.10.0/targets/x86/64/
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
from pathlib import Path

import bcrypt

import agh
from profiles import MODES, RULES
from vmnet import VM, Hub

ADGUARD, APP, ROUTER = "192.168.10.2", "192.168.10.3", "192.168.10.4"
CHILDREN = "192.168.20.0/24"
LAB = Path(__file__).resolve().parent
ROUTER_FILES = LAB.parent / "router"
OPEN = "11.22.33.44"  # what the pretend internet answers for every name
MACS = {"tablet": "02:00:00:00:02:01", "laptop": "02:00:00:00:02:02"}
SETUP_NAME = "setup.home.arpa"

PAIR_PAGE = """#!/bin/sh
printf 'Content-Type: text/plain\\r\\n\\r\\n%s %s\\n' "$REMOTE_ADDR" "$QUERY_STRING"
"""

# Takes the router's device list, from the router only.
DEVICES_PAGE = f"""#!/bin/sh
printf 'Content-Type: text/plain\\r\\n\\r\\n'
[ "$REMOTE_ADDR" = {ROUTER} ] || {{ echo refused; exit; }}
cat > /tmp/devices.new && mv /tmp/devices.new /tmp/devices.json
echo ok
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
        rules = RULES + f"||{SETUP_NAME}^$dnsrewrite=NOERROR;A;{APP}\n"
        prox = {"/tmp/agh/AdGuardHome": agh.install()[0].read_bytes(),
                "/tmp/agh/AdGuardHome.yaml": json.dumps(conf), "/root/list.txt": rules,
                f"/tmp/agh/data/filters/{agh.WHITELIST_ID}.txt": rules,
                "/root/fetch": FETCH, "/srv/cgi-bin/pair": PAIR_PAGE,
                "/srv/cgi-bin/devices": DEVICES_PAGE}

        device_net = ("config interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n"
                      "\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\n"
                      "config device 'card'\n\toption name 'eth0'\n"
                      "config interface 'lan'\n\toption device 'eth0'\n\toption proto 'dhcp'\n"
                      "config interface 'lan6'\n\toption device 'eth0'\n\toption proto 'dhcpv6'\n")
        self.vms: list[VM] = []
        self.router = self._vm(directory, "router", image,
                               [(lan, "02:00:00:00:01:01"), (wan, "02:00:00:00:01:02")], router)
        self.prox = self._vm(directory, "prox", image, [(wan, "02:00:00:00:03:01")], prox, 384)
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
                      f"uhttpd -p {APP}:80 -h /srv; "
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

    # What the profile app would do, from its own machine.
    def adguard(self, path: str, body: dict | None = None) -> dict | None:
        data = f" '{json.dumps(body)}'" if body else ""
        out = self.prox.run(f"/root/fetch http://127.0.0.1:3000/control/'{path}'{data}")
        return json.loads(out) if out.startswith(("{", "[")) else None

    def macs(self) -> dict[str, list[str]]:
        """MAC address -> IPv4 addresses, from the list the router sends now."""
        self.router.run(self.send_list.removeprefix("* * * * * "))
        hints = json.loads(self.prox.run("cat /tmp/devices.json"))
        return {mac.lower(): h.get("ipaddrs", []) for mac, h in hints.items()}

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
        page = net.devices[device].run(f"uclient-fetch -q -T 5 -O - http://{APP}/cgi-bin/pair?code")
        result[device] = (net.ip(device), net.seen_as(name), page.split(" ")[0])
        print(f"  {device}: address {net.ip(device)}, lookup {answer}, "
              f"AdGuard sees {net.seen_as(name) or 'nothing'}, app sees {page or 'nothing'}", flush=True)
    return result


def client(name: str, mode: str, ids: list[str]) -> dict:
    return {"name": name, "ids": ids, "upstreams": [], **MODES[mode]}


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
    check("so would the app's web page", all(s[2] == ROUTER for s in seen.values()))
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
    check("so does the app's web page", all(s[2] == s[0] for s in seen.values()))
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
    router.run(f"mkdir -p /etc/crontabs; echo '{net.send_list}' > /etc/crontabs/root; service cron restart")
    time.sleep(65)
    check("the list arrives within a minute", '"' in net.prox.run("cat /tmp/devices.json"))
    router.run("rm /etc/crontabs/root; service cron restart")
    macs = net.macs()
    for device, mac in MACS.items():
        check(f"{device} has {mac}", net.ip(device) in macs.get(mac, []), macs.get(mac))
    forged = net.devices["laptop"].run(
        f"uclient-fetch -q -O - --post-data='{{}}' http://{APP}/cgi-bin/devices")
    check("a list sent by a child's device is refused", forged == "refused", forged)

    print("\n6. Strict default for every device, then pairing")
    net.adguard("clients/add", client("unknown", "study", [CHILDREN, ROUTER]))
    for device in MACS:
        check(f"unpaired {device}: only the list",
              (net.lookup(device, "www.khanacademy.org"), net.lookup(device, "games.example"))
              == ("open", "blocked"))
    page = net.devices["laptop"].run(
        f"echo nameserver {ADGUARD} > /tmp/resolv.conf; "
        f"uclient-fetch -q -T 5 -O - 'http://{SETUP_NAME}/cgi-bin/pair?code=4821'")
    check("an unpaired device can open the setup page by name", page == f"{net.ip('laptop')} code=4821", page)

    paired = {}

    def sync() -> None:
        """Give each paired device the addresses its MAC has now."""
        now = net.macs()
        for name, mode in paired.items():
            data = client(name, mode, [MACS[name], *now.get(MACS[name], [])])
            known = {c["name"] for c in net.adguard("clients")["clients"] or []}
            if name in known:
                net.adguard("clients/update", {"name": name, "data": data})
            else:
                net.adguard("clients/add", data)

    def expect(modes: dict[str, str]) -> None:
        want = {"study": ("open", "blocked", "blocked"), "kid": ("open", "open", "blocked"),
                "off": ("open", "open", "open")}
        for device, mode in modes.items():
            got = tuple(net.lookup(device, n) for n in ("www.khanacademy.org", "games.example", "tiktok.com"))
            check(f"{device} in {mode}: Khan Academy, a game, TikTok", got == want[mode], ", ".join(got))

    for modes in ({"tablet": "study", "laptop": "off"}, {"tablet": "kid", "laptop": "study"},
                  {"tablet": "off", "laptop": "kid"}):
        paired.update(modes)
        sync()
        expect(modes)

    print("\n7. A device changes its address, then its MAC (tablet is on off)")
    tablet = net.devices["tablet"]
    old = net.ip("tablet")
    tablet.run("uci set network.lan.proto=static; uci set network.lan.ipaddr=192.168.20.60; "
               "uci set network.lan.netmask=255.255.255.0; uci set network.lan.gateway=192.168.20.1; "
               "uci commit; service network restart; sleep 6")
    check("a hand-set address gets the strict default", net.lookup("tablet", "games.example") == "blocked",
          f"{old} -> {net.ip('tablet')}")
    sync()
    check("after the next sync it has its own mode again", net.lookup("tablet", "games.example") == "open")
    tablet.run("uci set network.lan.proto=dhcp; uci delete network.lan.ipaddr; "
               "uci set network.card.macaddr=02:00:00:00:02:99; uci commit; service network restart; sleep 8")
    sync()
    check("a new MAC address counts as an unknown device, strict default",
          net.lookup("tablet", "games.example") == "blocked", net.ip("tablet"))

    print("\n8. The profile app stops")
    net.prox.run("killall uhttpd")
    check("laptop keeps its mode", net.lookup("laptop", "tiktok.com") == "blocked")


if __name__ == "__main__":
    sys.exit(main())
