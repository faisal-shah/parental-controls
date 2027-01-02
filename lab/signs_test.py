#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# ///
"""Test app/signs.py: when it says that the cable is bad or the air full, and when it must not.

    ./signs_test.py

Files and functions stand for what the router's kernel says. The times are made up."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
sys.dont_write_bytecode = True

import signs

failures = 0
BOTH, OLD = 0x62ef, 0x4f  # what a port for 1000 Mbit/s can do, and one for 100


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


class Router:
    """One with a cable and two radios."""

    def __init__(self, folder: Path):
        self.net, self.now, self.cable, self.changes = folder / "net", 1e6, (1000, BOTH, BOTH), 2
        self.air = {"wl0-ap0": [2412, 1000, 100, 0], "wl1-ap0": [5745, 1000, 20, 0]}  # its MHz, and in ms: all, others, itself
        for device in ("wan", *self.air):
            (self.net / device).mkdir(parents=True)
        for device in self.air:
            (folder / f"phy{device[2]}").mkdir()
            (self.net / device / "phy80211").symlink_to(folder / f"phy{device[2]}")
        self.signs = signs.Signs(self.net, "wan", lambda _: self.cable, self.survey)

    def survey(self, device: str) -> str:
        mhz, active, others, own = self.air.get(device, self.air["wl0-ap0"])
        return (f"Survey data from {device}\n\tfrequency:\t\t\t{mhz} MHz [in use]\n\tnoise:\t\t\t\t-90 dBm\n\tchannel active time:\t\t{active} ms\n\tchannel busy time:\t\t{others + own} ms\n"
                f"\tchannel transmit time:\t\t{own} ms\nSurvey data from {device}\n\tfrequency:\t\t\t{mhz + 25} MHz\n\tchannel active time:\t\t40 ms\n\tchannel busy time:\t\t40 ms\n")

    def go_on(self, looks: int, others: float = .1, own: float = .1, device: str = "wl0-ap0") -> None:
        for _ in range(looks):
            self.now += signs.EVERY
            (self.net / "wan/carrier_changes").write_text(f"{self.changes}\n")
            for name, air in self.air.items():
                air[1] += 300000
                air[2] += int(300000 * (others if name == device else .02))
                air[3] += int(300000 * (own if name == device else .02))
            self.signs.look(self.now)

    def cable_said(self) -> str:
        return self.signs.of_cable(self.now)

    def full(self) -> list[str]:
        return self.signs.full_bands(self.now)


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        r = Router(Path(folder))
        r.go_on(15)
        check("all is well", r.cable_said() == "" and r.full() == [], (r.cable_said(), r.full()))
        for _ in range(2):
            r.changes += 2
            r.go_on(20)
        check("the cable was out twice: nothing is said", r.cable_said() == "", r.cable_said())
        r.changes += 6  # the box at the other end restarts, and its port with it several times
        r.go_on(1)
        check("a third time: it is said, each time counted once", "out 3 times" in r.cable_said(), r.cable_said())
        r.go_on(280)
        check("a day later it is not", r.cable_said() == "", r.cable_said())

        r.cable = 100, BOTH, BOTH
        r.go_on(1)
        check("slow once: it may have just been put in", r.cable_said() == "")
        r.go_on(1)
        check("slow, and both ends could do more", "only 100 Mbit/s" in r.cable_said(), r.cable_said())
        for what, cable in (("the box in front can do no more", (100, BOTH, OLD)), ("nothing is in it", (0xffffffff, BOTH, 0)), ("the cable is changed", (1000, BOTH, BOTH)),
                            ("faster than that", (2500, BOTH | 1 << 47, BOTH | 1 << 47))):
            r.cable = cable
            r.go_on(3)
            check(f"{what}: nothing is said", r.cable_said() == "", r.cable_said())
        r.cable = 100, BOTH, BOTH
        r.go_on(3)
        (r.net / "wan").rename(r.net / "gone")
        r.signs.look(r.now)
        check("the internet no longer comes by it: nothing is said", r.cable_said() == "", r.cable_said())
        (r.net / "gone").rename(r.net / "wan")

        r.go_on(12)
        r.go_on(5, others=.7)
        check("the air is full for less than half an hour: nothing is said", r.full() == [], r.full())
        r.go_on(3, others=.7)
        check("for the most of an hour: it is said, for that radio", r.full() == ["2g"], r.full())
        r.go_on(200)
        check("and still when somebody looks later that day", r.full() == ["2g"], r.full())
        r.go_on(100)
        check("the next day not", r.full() == [], r.full())
        r.go_on(40, others=.05, own=.9)
        check("the router itself sends all the time: nothing is said", r.full() == [], r.full())
        r.go_on(5, others=.7)
        r.air["wl0-ap0"][1:] = [5, 5, 0]
        r.go_on(5, others=.7)
        check("the radio started again: counted from there", r.full() == [], r.full())
        (r.net / "wl0-sta0").mkdir()
        (r.net / "wl0-sta0/phy80211").symlink_to(Path(folder, "phy0"))
        r.go_on(30, others=.9)
        check("joined to the router in front, whose channel it has: nothing is said", r.full() == [], r.full())
        r.go_on(30, others=.9, device="wl1-ap0")
        check("the other radio is", r.full() == ["5g"], r.full())
        bare = signs.Signs(Path(folder, "empty"), "", lambda _: 1 / 0, lambda _: 1 / 0)
        bare.look(1)
        check("no radio and no port: nothing is said", bare.of_cable(1) == "" and bare.full_bands(1) == [])
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
