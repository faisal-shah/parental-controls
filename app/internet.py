"""The router's firewall: which devices may use the internet, and how much each one uses it.

The app has a table of its own in nftables, so nothing of OpenWrt's own rules is
touched, and a restart of the firewall leaves it alone. "The internet" is every address
that is not a private one: a device that is off still reaches this app, AdGuard, a
printer and all else at home. A device is its MAC address, for IPv4 and IPv6 alike.

The table lives in the kernel. It stays if the app crashes, and server.py takes it out
when the app is stopped, so no version of the app leaves a device shut out behind it.
"""

from __future__ import annotations

import json
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass

TABLE = "inet adguard_profiles"
HOME4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/3 }"
HOME6 = "{ fc00::/7, fe80::/10, ff00::/8 }"
SETS = {"up4": "ether_addr . ipv4_addr", "up6": "ether_addr . ipv6_addr", "down4": "ipv4_addr", "down6": "ipv6_addr"}


class FirewallError(Exception):
    """What nftables said."""


@dataclass(frozen=True)
class Access:
    """Who may not use the internet: the devices in `off` and, unless `known` is None,
    every device that is not in `known`."""
    off: frozenset[str] = frozenset()
    known: frozenset[str] | None = None


class Firewall:
    def __init__(self, nft: str, device: str, used: Callable[[dict[str, list[int]]], None]):
        """`device` is the router's own network, such as br-lan. `used` gets the bytes that
        each MAC address received and sent since the last time."""
        self.nft, self.device, self.used = nft, device, used
        self.lock = threading.RLock()
        self.loaded: Access | None = None  # None: not known
        self.closed = False
        self.before: dict[tuple[str, str], int] = {}  # what each counter said last
        self.owner: dict[str, str] = {}  # address -> the MAC address that last used it

    def run(self, *args: str, given: str | None = None) -> str:
        try:
            done = subprocess.run([self.nft, *args], input=given, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise FirewallError(str(exc)) from exc
        if done.returncode:
            raise FirewallError(" ".join(done.stderr.split())[:300] or f"nft ended with {done.returncode}")
        return done.stdout

    def rules(self, access: Access) -> str:
        """The whole table. Loaded as one piece, it replaces the one before in one step."""
        def macs(name: str, them: frozenset[str]) -> str:
            return f"set {name} {{ type ether_addr; {f'elements = {{ {", ".join(sorted(them))} }}; ' if them else ''}}}"

        counters = "\n".join(f"set {name} {{ type {kind}; size 4096; flags dynamic,timeout; timeout 1h; counter; }}" for name, kind in SETS.items())
        return f"""
add table {TABLE}
delete table {TABLE}
table {TABLE} {{
{macs("off", access.off)}
{macs("known", access.known or frozenset())}
{counters}
chain refuse {{
	meta l4proto tcp reject with tcp reset
	reject with icmpx admin-prohibited
}}
chain forward {{
	type filter hook forward priority filter - 5; policy accept;
	ip saddr != {HOME4} oifname "{self.device}" update @down4 {{ ip daddr }} accept
	ip6 saddr != {HOME6} oifname "{self.device}" update @down6 {{ ip6 daddr }} accept
	iifname != "{self.device}" accept
	ip daddr {HOME4} accept
	ip6 daddr {HOME6} accept
	ether saddr @off goto refuse
	{"" if access.known is None else "ether saddr != @known goto refuse"}
	update @up4 {{ ether saddr . ip saddr }} accept
	update @up6 {{ ether saddr . ip6 saddr }}
}}
}}
"""

    def put(self, access: Access) -> None:
        """Let these rules apply, also to what is already running: a video stops too."""
        with self.lock:
            if self.closed or access == self.loaded:
                return
            if self.loaded is not None:  # a table from before a crash is not counted: some of it was already
                self.count()
            self.loaded = None
            self.run("-f", "-", given=self.rules(access))
            self.loaded, self.before = access, {}

    def count(self) -> bool:
        """Read the counters. False if the table is not as it was loaded, or nft says something that this does not know."""
        with self.lock:
            try:
                return self.add_up(json.loads(self.run("-j", "list", "table", *TABLE.split()))["nftables"])
            except (FirewallError, ValueError, KeyError, TypeError):
                return False

    def add_up(self, table: list[dict]) -> bool:
        sets = {part["set"]["name"]: part["set"].get("elem", []) for part in table if "set" in part}
        now: dict[tuple[str, ...], int] = {}
        sums: dict[str, list[int]] = {}
        for name in SETS:  # those of what was sent first: they say whose an address is
            for elem in (e["elem"] for e in sets.get(name, [])):
                value, bytes_now = elem["val"], elem["counter"]["bytes"]
                key = (name, *(value["concat"] if name.startswith("up") else [value]))
                address, before = key[-1], self.before.get(key, 0)
                fresh = bytes_now - before if bytes_now >= before else bytes_now  # a counter that ran out starts again
                if name.startswith("up"):
                    mac = key[1]
                    if fresh or address not in self.owner:  # an address may have gone from one device to another
                        self.owner[address] = mac
                elif not (mac := self.owner.get(address)):
                    continue  # nothing was sent from there yet, so it counts the next time
                now[key] = bytes_now
                sums.setdefault(mac, [0, 0])[name.startswith("up")] += fresh
        self.before, heard = now, {key[-1] for key in now}
        self.owner = {address: mac for address, mac in self.owner.items() if address in heard}
        self.used(sums)
        return self.loaded is not None and {"off", "known"} <= sets.keys() and \
            (frozenset(sets["off"]), frozenset(sets["known"])) == (self.loaded.off, self.loaded.known or frozenset())

    def tend(self) -> None:
        """Count, and put the table back if something took it out."""
        with self.lock:
            if not self.count() and (access := self.loaded) is not None:
                self.loaded = None
                self.put(access)

    def leave(self) -> None:
        """Take the table out: every device may use the internet again."""
        with self.lock:
            try:
                self.count()
            finally:
                self.closed = True
                self.run("-f", "-", given=f"add table {TABLE}\ndelete table {TABLE}\n")
