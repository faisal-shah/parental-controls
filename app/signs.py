"""Signs that the cable from the internet is bad, or the air full of other Wi-Fi networks. They are seen without
disturbing anything: the router counts both by itself, and this looks at the counters every few minutes."""

from __future__ import annotations

import array
import fcntl
import socket
import struct
import subprocess
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path

import radio

EVERY = 300  # seconds between two looks
DAY = 86400
DROPS = 3  # so often within a day a cable is not just put in again
HOUR = 12  # looks
FULL = .5  # the share of the time that others send, from which on a Wi-Fi is slow
GIGABIT = 1 << 5  # in the kernel's list of what a port can do (ETHTOOL_LINK_MODE_1000baseT_Full)

OUT = ("The cable from the internet was out {} times within a day, the last time at {}. Push both ends in until they click. If that does not help, "
       "try another cable. It is also out for a moment when the box at the other end restarts.")
SLOW = ("The cable from the internet carries only {} Mbit/s, although the router and the box at the other end can do 1000. Push both ends in until they "
        "click. If this message stays, try another cable, one that says Cat 5e or higher.")


def link(device: str) -> tuple[int, int, int]:
    """Of a port: its speed in Mbit/s, what it can do, and what the other end says that it can do (ETHTOOL_GLINKSETTINGS)."""
    def ask(words: int) -> bytes:
        room = array.array("B", struct.pack("=II7Bb4B", 0x4c, *[0] * 8, words, *[0] * 4) + bytes(28 + 3 * 127 * 4))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            fcntl.ioctl(s, 0x8946, struct.pack("16sP16x", device.encode(), room.buffer_info()[0]))
        return room.tobytes()

    words = -struct.unpack_from("b", ask(0), 15)[0]  # the kernel first says how long its lists are
    said = ask(words)
    able, _, other = (int.from_bytes(said[48 + i * words * 4:][:words * 4], "little") for i in range(3))
    return struct.unpack_from("=I", said, 4)[0], able, other


def survey(device: str) -> str:
    """The whole path: the app has no PATH in its jail."""
    return subprocess.run(["/usr/sbin/iw", "dev", device, "survey", "dump"], capture_output=True, text=True, errors="replace", timeout=10, check=False).stdout


class Signs:
    def __init__(self, devices: Path, cable: str, link: Callable[[str], tuple[int, int, int]] = link, survey: Callable[[str], str] = survey):
        self.devices, self.cable, self.link, self.survey = devices, cable, link, survey
        self.changes: int | None = None  # how often the cable went in or out since the router started
        self.drops: deque[float] = deque(maxlen=100)  # when it had, one for each look
        self.slow: list[int] = []  # its speed at each look, while that is less than both ends can do
        self.heard: dict[str, dict[int, tuple[float, int]]] = {}  # of each radio, by frequency: the time others sent, and all of it
        self.busy: dict[str, deque[float]] = {}  # of each radio, the share between two looks
        self.crowded: dict[str, float] = {}  # by band: when it was last so for the most of an hour

    def look(self, now: float) -> None:
        self.look_at_cable(now)
        self.look_at_air(now)

    def look_at_cable(self, now: float) -> None:
        try:
            changes = int((self.devices / self.cable / "carrier_changes").read_text())
            speed, able, other = self.link(self.cable)
        except (OSError, ValueError):  # the internet does not come by this port, or nothing is in it
            self.slow.clear()
            return
        if self.changes is not None and changes > self.changes:
            self.drops.append(now)
        self.changes = changes
        if 0 < speed < 1000 and able & other & GIGABIT:
            self.slow.append(speed)
        else:
            self.slow.clear()

    def look_at_air(self, now: float) -> None:
        radios: dict[str, list[str]] = {}
        for place in self.devices.glob("*/phy80211"):
            radios.setdefault(place.resolve().name, []).append(place.parent.name)
        for name, on in radios.items():
            if any("-sta" in device for device in on):  # joined to the router in front, so the channel is that one's
                self.busy.pop(name, None)
                continue
            before, this = self.heard.get(name, {}), {mhz: (one["busy"] * one["active"], one["active"]) for mhz, one in radio.survey(self.survey(on[0])).items()}
            self.heard[name] = this
            spent = {mhz: active - before[mhz][1] for mhz, (_, active) in this.items() if mhz in before}
            mhz = max(spent, key=spent.get, default=None)  # the one it is on: at the others it only looks
            if mhz is None or spent[mhz] <= 0:  # the first look, or the radio has started again
                self.busy.pop(name, None)
                continue
            last = self.busy.setdefault(name, deque(maxlen=HOUR))
            last.append((this[mhz][0] - before[mhz][0]) / spent[mhz])
            if len(last) == HOUR and sorted(last)[HOUR // 2] >= FULL:
                self.crowded[radio.band_of(mhz)] = now

    def of_cable(self, now: float) -> str:
        lately = [t for t in self.drops if t > now - DAY]
        if len(lately) >= DROPS:
            return OUT.format(len(lately), time.strftime("%H:%M", time.localtime(time.time() - now + lately[-1])))
        return SLOW.format(self.slow[-1]) if len(self.slow) > 1 else ""

    def full_bands(self, now: float) -> list[str]:
        return sorted(band for band, at in self.crowded.items() if at > now - DAY)
