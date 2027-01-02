#!/usr/bin/env python3
"""What the app needs of the router and has no right to do itself. Runs as root, apart from it.

    router.py run        look which networks are around, move this one away from a clash, and do what the app asked for
    router.py password adguard|router
                         make the text on standard input the password of AdGuard's pages, or the router's own
    router.py adguard    let AdGuard answer at ADDRESS, and the app log in to it

adguard-profiles-router.init starts `run` when a network comes up and when the app leaves
a request. updater.py works the same way for updates.

This router's own network must differ from every other that its devices are to reach. That
of the router in front is known, and a clash with it takes the internet away: then this one
moves at once. A network behind that one is found by asking all of its addresses, through
the front; that takes nothing away but what is in it, so the app shows it, and a person decides.

Until the first device is set up, the router takes it that it is new where it is: each time
it is switched on, it listens and chooses its channels. Later a person decides about them.

The app, AdGuard and the devices use ADDRESS, which never changes, so nothing else has to
know where the network is.
"""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import passwords
import updater
import wifi

ADDRESS = "192.0.2.1"  # for documentation (RFC 5737), so no network has it. It is on the router's loopback device
SETTINGS = "adguard-profiles"
STATUS = Path("/var/run/adguard-profiles-router/status.json")  # in memory: this is written often
SHADOW = Path("/etc/shadow")
REQUEST = Path("/var/run/adguard-profiles/router-request")
LOCK = Path("/var/lock/adguard-profiles-router")
MOVING = updater.HOME / "moving.json"
JOINING = updater.HOME / "joining.json"
STATE = updater.HOME / "state"  # the app's
CHOICES = [ipaddress.ip_network(f"{n}.0/24") for n in (*(f"192.168.{n}" for n in (73, 74, 83, 84, 93, 94, 113, 114)), "10.73.84", "172.29.73")]  # not what routers come with
SETTLE = 30  # seconds, for this router to have its new address
LISTEN = 1.5  # seconds, for answers from the other side of the house
ASK = 6  # seconds at most for sending the pings: each waits when the router in front is not there
Network = ipaddress.IPv4Network


class RouterError(Exception):
    """A reason to show to the person."""


def run(*command: str, given: str | None = None, may_fail: bool = False) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60, check=False, input=given)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RouterError(f"{command[0]}: {exc}") from exc
    if done.returncode and not may_fail:
        raise RouterError(f"{' '.join(command[:3])}: {(done.stderr or done.stdout).strip()[-400:] or 'failed'}")
    return done.stdout.rstrip("\n")


def setting(name: str, default: str = "") -> str:
    try:
        return run("uci", "-q", "get", name)
    except RouterError:  # not set
        return default


def write(path: Path, text: str, mode: int) -> None:
    """The old text or the new, also after a power cut."""
    temporary = path.with_name(path.name + ".new")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        os.fchmod(f.fileno(), mode)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


# The networks

class Around:
    """The networks that this router knows of."""

    def __init__(self) -> None:
        own = setting(f"{SETTINGS}.main.network", "lan")
        self.lan: ipaddress.IPv4Interface | None = None
        self.front: ipaddress.IPv4Interface | None = None  # this router in the network in front of it
        self.device = ""  # and the way there
        self.others: set[Network] = set()
        for interface in json.loads(run("ubus", "call", "network.interface", "dump"))["interface"]:
            if not interface["up"] or interface["interface"] == "loopback":
                continue
            has = [ipaddress.ip_interface(f"{a['address']}/{a['mask']}") for a in interface.get("ipv4-address", [])]
            if interface["interface"] == own:
                self.lan = has[0] if has else None
                continue
            self.others |= {i.network for i in has}
            for route in interface.get("route", []):
                if ":" in route["target"]:
                    continue
                if route["mask"]:
                    self.others.add(ipaddress.ip_network(f"{route['target']}/{route['mask']}", strict=False))
                elif has:
                    self.front, self.device = has[0], interface["l3_device"]

    def clash(self, network: Network) -> Network | None:
        return next((n for n in sorted(self.others) if n.overlaps(network)), None)

    def behind_another(self) -> bool:
        return bool(self.front) and any(self.front in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def answers(networks: list[Network], device: str, but: set[str] = frozenset()) -> set[str]:
    """Which addresses of these networks answer a ping that leaves by this device, whatever this router's own network is."""
    found: set[str] = set()
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        s.settimeout(.05)
        mark = os.getpid() & 0xffff
        ping = struct.pack("!BBHHH", 8, 0, ~(0x800 + mark + 1 + (0x800 + mark + 1 >> 16)) & 0xffff, mark, 1)

        def hear() -> bool:
            try:
                packet, (source, _) = s.recvfrom(200)
            except (TimeoutError, BlockingIOError):
                return False
            kind, _, _, theirs = struct.unpack("!BBHH", packet[(packet[0] & 15) * 4:][:6])
            if kind == 0 and theirs == mark and source not in but:
                found.add(source)
            return True

        end = time.monotonic() + ASK
        for network in networks:
            for n, address in enumerate(network.hosts()):
                if time.monotonic() > end:
                    break
                try:
                    s.sendto(ping, (str(address), 0))
                except OSError:  # no way there now
                    continue
                if n % 32 == 31:
                    hear()
        end = time.monotonic() + LISTEN
        while time.monotonic() < end:
            hear()
    wanted = set(networks)
    return {a for a in found if any(ipaddress.ip_address(a) in n for n in wanted)}


def within(text: str, network: Network) -> str | None:
    """The last number of an address of this network, such as 20 of 192.168.73.20."""
    try:
        address = ipaddress.ip_address(text.partition("/")[0])
    except ValueError:
        return None
    return str(address).rpartition(".")[2] if address in network else None


def move(to: Network) -> None:
    """Give this router's network other addresses, and all that names one of the old: fixed
    addresses and port forwards. Noted first, and finished by finish_move() if it is cut short."""
    lan = Around().lan
    host = lan.ip if lan.network.prefixlen == to.prefixlen else lan.network.network_address + 1
    write(MOVING, json.dumps({"from": str(lan.network), "to": str(to), "host": str(host).rpartition(".")[2]}), 0o644)
    finish_move()


def finish_move() -> None:
    note = json.loads(MOVING.read_text())
    old, new = Network(note["from"]), Network(note["to"])
    base = str(new.network_address).rpartition(".")[0]
    own = setting(f"{SETTINGS}.main.network", "lan")
    for config in ("dhcp", "firewall"):
        for line in run("uci", "-X", "show", config).splitlines():
            name, _, value = line.partition("=")
            values = re.findall(r"'([^']*)'", value)
            if any(within(v, old) for v in values):
                changed = [f"{base}.{last}" + v[len(v.partition("/")[0]):] if (last := within(v, old)) else v for v in values]
                if len(values) == 1:
                    run("uci", "set", f"{name}={changed[0]}")
                else:
                    run("uci", "delete", name)
                    for v in changed:
                        run("uci", "add_list", f"{name}={v}")
        run("uci", "commit", config)
    for name in ("ipaddr", "netmask"):
        if setting(f"network.{own}.{name}"):
            run("uci", "delete", f"network.{own}.{name}")
    run("uci", "add_list", f"network.{own}.ipaddr={base}.{note['host']}/{new.prefixlen}")
    run("uci", "commit", "network")
    for service, what in (("network", "reload"), ("firewall", "reload"), ("dnsmasq", "restart"), ("mdns-repeater", "restart")):
        if Path("/etc/init.d", service).exists():
            run(f"/etc/init.d/{service}", what)
    end = time.monotonic() + SETTLE
    while not ((lan := Around().lan) and lan.network == new):
        if time.monotonic() > end:
            raise RouterError(f"The router did not get its new address in {new}. This is tried again when it starts.")
        time.sleep(.5)
    MOVING.unlink()
    reconnect(own)


def reconnect(own: str) -> None:
    """Have the devices ask for an address again: for them the cable was out, and the Wi-Fi away.
    One behind a switch keeps its old address until it asks by itself, within half an hour."""
    bridge = Path("/sys/class/net", json.loads(run("ubus", "call", f"network.interface.{own}", "status")).get("l3_device", "br-lan"), "brif")
    ports = [p.name for p in bridge.iterdir() if not Path("/sys/class/net", p.name, "phy80211").exists()] if bridge.exists() else []
    wifi = lambda what: run("/sbin/wifi", what, may_fail=True) if Path("/sbin/wifi").exists() else None
    try:
        for port in ports:
            run("ip", "link", "set", port, "down", may_fail=True)
        wifi("down")
        time.sleep(3)
    finally:
        for port in ports:
            run("ip", "link", "set", port, "up", may_fail=True)
        wifi("up")


def follow_front(around: Around, before: str | None) -> None:
    """The pages are open to the network in front, if a person wanted that. It may have become another than
    `before`, or be reached by another way, which mdns-repeater only sees when it starts."""
    if around.device and (was := setting("mdns_repeater.main.interface").split()):
        if around.device not in was:
            run("uci", "delete", "mdns_repeater.main.interface")
            for device in (was[0], around.device):
                run("uci", "add_list", f"mdns_repeater.main.interface={device}")
            run("uci", "commit", "mdns_repeater")
            before = None
        if str(around.front) != before:
            run("/etc/init.d/mdns-repeater", "restart")
    if around.behind_another() and (was := setting("firewall.adguard_pages.src_ip")) and was != str(around.front.network):
        run("uci", "set", f"firewall.adguard_pages.src_ip={around.front.network}")
        run("uci", "commit", "firewall")
        run("/etc/init.d/firewall", "reload")


def look(before: str | None) -> dict:
    """What there is around, for the app, and was `before` in front. Moves away from the network in front, if that is needed."""
    around = Around()
    if not around.lan:
        return {}
    follow_front(around, before)
    if around.clash(around.lan.network) and (to := next((n for n in CHOICES if not around.clash(n)), None)):
        print(f"{around.lan.network} is also the network in front, or one that this router knows. Moving to {to}.", flush=True)
        move(to)
        around = Around()
        follow_front(around, str(around.front))  # if both had the same addresses, the rule for the one in front was moved too
    found = {"lan": str(around.lan), "front": str(around.front) if around.behind_another() else None, "clash": [], "free": [],
             "open": bool(setting("firewall.adguard_pages"))}
    free = [n for n in CHOICES if not around.clash(n) and n != around.lan.network]
    if around.behind_another():
        there = answers([around.lan.network, *free], around.device, {str(around.lan.ip), str(around.front.ip)})
        found["clash"] = sorted((a for a in there if ipaddress.ip_address(a) in around.lan.network), key=ipaddress.ip_address)
        free = [n for n in free if not any(ipaddress.ip_address(a) in n for a in there)]
    return found | {"free": [str(n) for n in free]}


# Passwords

ADGUARD_LOGIN = "admin"  # for a person; the app has one of its own


def adguard_file() -> Path:
    return Path(setting("adguardhome.config.config_file", "/etc/adguardhome/adguardhome.yaml"))


def with_user(text: str, name: str, kept: str) -> str:
    """AdGuard's settings with this login. It can change its logins in no other way."""
    block = re.search(r"^users:.*\n(?:[ -].*\n)*", text, re.MULTILINE)
    if not block:
        raise RouterError(f"{adguard_file()} has no list of users")
    users = dict(re.findall(r"^ *- name: (.*)\n +password: (.*)\n", block[0], re.MULTILINE)) | {name: kept}
    return text[:block.start()] + "users:\n" + "".join(f"  - name: {n}\n    password: {p}\n" for n, p in users.items()) + text[block.end():]


def answering_at(text: str, address: str) -> str:
    changed, times = re.subn(r"^  bind_hosts:.*\n(?:    .*\n|  - .*\n)*", f"  bind_hosts:\n    - {address}\n", text, count=1, flags=re.MULTILINE)
    if not times:
        raise RouterError(f"{adguard_file()} does not say where AdGuard answers")
    return changed


@contextlib.contextmanager
def adguard_stopped():
    """It writes its files when it likes. Names are not looked up for these seconds."""
    run("/etc/init.d/adguardhome", "stop")
    try:
        for _ in range(100):
            if not running("AdGuardHome"):
                break
            time.sleep(.1)
        yield
    finally:
        run("/etc/init.d/adguardhome", "start")


def change_adguard(change: Callable[[str], str]) -> None:
    file = adguard_file()
    if change(before := file.read_text()) == before:
        return
    with adguard_stopped():
        was = file.stat()
        text = change(file.read_text())
        write(file, text, was.st_mode & 0o777)
        os.chown(file, was.st_uid, was.st_gid)


def running(name: str) -> bool:
    return subprocess.run(["pidof", name], capture_output=True, check=False).returncode == 0


def root_hash(text: str) -> str:
    return re.search(r"^root:([^:]*):", text, re.MULTILINE)[1]


def with_root(text: str, kept: str) -> str:
    return re.sub(r"^root:[^:]*:[^:]*:", lambda _: f"root:{kept}:{int(time.time() // 86400)}:", text, count=1, flags=re.MULTILINE)


def set_password(of: str, kept: str) -> None:
    if of == "adguard":
        change_adguard(lambda text: with_user(text, ADGUARD_LOGIN, kept))
    else:
        write(SHADOW, with_root(SHADOW.read_text(), kept), 0o600)


def unused() -> bool:
    """Nobody has set up a device yet, so the router may be new in this house."""
    try:
        return not json.loads((STATE / "state.json").read_text())["devices"]
    except FileNotFoundError:
        return True
    except (OSError, ValueError, KeyError):  # damaged: the app has another one
        return False


# What it is started for

def carry_out(request: dict, seen: dict) -> tuple[str, Callable[[], object] | None]:
    """What to tell the app, and what to do after that, because it takes long or cuts the app off from whoever
    asked. `seen` is what was measured last."""
    match request:
        case {"do": "move", "to": str(wanted)}:
            around = Around()
            to = next((n for n in CHOICES if str(n) == wanted), None)
            if not to or around.clash(to):
                raise RouterError("That one is not free any more. Choose another.")
            return f"Changing to {to}.", lambda: move(to) or f"The addresses are changed to {to}."
        case {"do": "password", "of": "adguard", "new": str(kept)} if passwords.is_hash(kept):
            set_password("adguard", kept)
            return "Changed.", None
        case {"do": "password", "of": "router", "old": str(typed), "new": str(kept)} if passwords.is_hash(kept):
            # Whoever takes over the app, or knows its PIN, must not get the router with it.
            if not passwords.fits(typed, root_hash(SHADOW.read_text())):
                raise RouterError("The router's password is not that one")
            set_password("router", kept)
            return "Changed.", None
        case {"do": "measure"}:
            return "Listening.", lambda: wifi.measure(run)
        case {"do": "channels", "channels": dict(wanted)}:
            wifi.set_channels(run, seen, wanted)
            return "Changing the channel.", lambda: wifi.reload(run)
        case {"do": "join"}:
            way = wifi.wanted_way(run, seen, request)
            return "Trying it.", lambda: wifi.switch(run, JOINING, lambda text: write(JOINING, text, 0o600), way)
    raise RouterError("The app asked for something unknown.")


def answer(request: dict, seen: dict) -> tuple[dict, Callable[[], object] | None]:
    try:
        text, after = carry_out(request, seen)
    except (RouterError, wifi.WifiError, OSError) as exc:
        return {"id": request.get("id"), "ok": False, "text": str(exc)}, None
    return {"id": request.get("id"), "ok": True, "text": text}, after


def save(status: dict) -> None:
    STATUS.parent.mkdir(mode=0o755, exist_ok=True)
    write(STATUS, json.dumps(status), 0o644)


def work() -> None:
    try:
        status = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        status = {"result": None, "said": None, "wifi": None}
    if MOVING.exists():
        finish_move()
    if JOINING.exists():
        wifi.go_back(run, JOINING)
        status["said"] = {"ok": False, "text": "The power went while another way to the internet was tried, so it is as before."}
    if not status.get("tuned") and unused() and wifi.there(run):
        save(status | {"doing": {"what": "measure", "since": int(time.time())}})
        try:
            status |= {"wifi": wifi.tune(run), "tuned": True, "said": {"ok": True, "text": "The Wi-Fi is now on the best channels for this place."}}
        except (RouterError, wifi.WifiError, OSError) as exc:  # tried again when the next network comes up
            status["said"] = {"ok": False, "text": str(exc)}
    while True:
        request = updater.take_request(REQUEST) if os.path.lexists(REQUEST) else None
        if request and request.get("do") != "look":
            status["result"], after = answer(request, status["wifi"] or wifi.NOTHING)
            if after:
                status |= {"doing": {"what": request["do"], "since": int(time.time())}, "said": None}
            save(status)  # the app waits for this
            if after:
                time.sleep(1)  # and tells its page
                try:
                    done = after()
                    if request["do"] == "measure":
                        status["wifi"], done = done, "The router has listened. What it suggests is under Router."
                    status["said"] = {"ok": True, "text": done}
                except (RouterError, wifi.WifiError, OSError) as exc:
                    status["said"] = {"ok": False, "text": str(exc)}
                status["doing"] = None
        status |= look(status.get("front")) | {"wifi": wifi.as_it_is(run, status["wifi"]), "uplink": wifi.joined(run), "at": int(time.time())}
        save(status)
        if not os.path.lexists(REQUEST):  # one may come during another
            return


def main() -> int:
    with open(LOCK, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            match sys.argv[1:]:
                case ["run"]:
                    work()
                case ["password", ("adguard" | "router") as of]:
                    text = sys.stdin.readline().rstrip("\n")
                    if why := passwords.wrong(text, of):
                        raise RouterError(f"The password {why}.")
                    set_password(of, passwords.hashed(text))
                case ["adguard"]:
                    name, secret = setting(f"{SETTINGS}.main.adguard_user"), setting(f"{SETTINGS}.main.adguard_password")
                    kept = dict(re.findall(r"^ *- name: (.*)\n +password: (.*)\n", adguard_file().read_text(), re.MULTILINE)).get(name, "")
                    kept = kept if passwords.is_hash(kept) and passwords.fits(secret, kept) else passwords.hashed(secret)
                    change_adguard(lambda text: answering_at(with_user(text, name, kept), ADDRESS))
                case _:
                    print(__doc__, file=sys.stderr)
                    return 2
        except (RouterError, wifi.WifiError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
