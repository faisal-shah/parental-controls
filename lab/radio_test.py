#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# ///
"""Check app/radio.py and app/wifi.py: which channel is suggested in rooms that are made up, and what changing one or
joining the router in front does to a made-up router, also when it does not work or the power goes in between."""

from __future__ import annotations

import json
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import radio
import wifi

import fake_air

failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


SURVEY = """Survey data from phy0-ap0
	frequency:			2412 MHz [in use]
	noise:				-89 dBm
	channel active time:		394327399 ms
	channel busy time:		36590082 ms
	channel receive time:		37425484 ms
	channel BSS receive time:	158197 ms
	channel transmit time:		7027018 ms
Survey data from phy0-ap0
	frequency:			2437 MHz
	noise:				-90 dBm
	channel active time:		40 ms
	channel busy time:		30 ms
Survey data from phy0-ap0
	frequency:			2462 MHz
	channel active time:		0 ms
	channel busy time:		0 ms
"""
BAND2 = [{"channel": n, "mhz": 2407 + 5 * n} for n in range(1, 12)]
BAND5 = [{"channel": n, "mhz": 5000 + 5 * n, "radar": 52 <= n <= 144} for n in (*range(36, 65, 4), *range(100, 145, 4), *range(149, 162, 4))]


def channel_of(mhz: int) -> int:
    if mhz == 2484:
        return 14
    return (mhz - {"2g": 2407, "5g": 5000, "6g": 5950}[radio.band_of(mhz)]) // 5


def heard(name: str, mhz: int, signal: int, width: int = 20) -> dict:
    low, high = radio.span(mhz, width)
    return {"name": name, "bssid": f"{name}-{mhz}", "mhz": mhz, "channel": channel_of(mhz), "signal": signal, "low": low, "high": high}


def room(band: str, width: int, networks: list[dict], measured: dict | None = None) -> list[dict]:
    return [o | radio.score(o["low"], o["high"], networks, measured or {}) for o in radio.choices(BAND2 if band == "2g" else BAND5, band, width)]


class PowerCut(BaseException):
    pass


def joining(folder: Path) -> None:
    print("A router")
    note, keep = folder / "note", lambda text: (folder / "note").write_text(text)
    air = fake_air.Air(folder / "air")
    seen = wifi.measure(air.run)
    small, big = seen["radios"]
    check("both radios, with what each can choose", ([o["channel"] for o in small["options"]], [o["channel"] for o in big["options"]]) == ([1, 6, 11], [36, 52, 100, 116, 132, 149]), seen["radios"])
    check("the suggestions", (small["channel"], small["suggested"], big["channel"], big["suggested"]) == (1, 11, 36, 149), seen["radios"])
    check("the ways in, the best band first", [(w["name"], [b["band"] for b in w["bands"]]) for w in seen["ways"] if w["name"] == "House"] == [("House", ["5g", "2g"])], seen["ways"])
    check("how they are locked", [(w["name"], [b["lock"] for b in w["bands"]]) for w in seen["ways"]] == [("House", ["sae-mixed", "psk2"]), ("Neighbour", ["psk2", "psk2"]), ("Bäckerei <3", ["psk2"]),
                                                                                                   ("Flat 7", ["psk2"]), ("Printer", ["none"])], seen["ways"])
    before = air.settings()
    for wrong in ({"radio0": 3}, {"radio9": 1}, {"radio0": "11; reboot"}, {"radio0": 11, "radio1": 7}):
        try:
            wifi.set_channels(air.run, seen, wrong)
            check(f"{wrong} is refused", False)
        except wifi.WifiError:
            check(f"{wrong} is refused, and nothing changed", air.settings() == before, air.settings())
    wifi.tune(air.run)
    now = wifi.as_it_is(air.run, seen)
    check("a change shows", [(r["channel"], r["suggested"]) for r in now["radios"]] == [(11, 11), (149, 149)], now["radios"])

    for wrong in ({"name": "Elsewhere", "band": "5g", "password": "long enough"}, {"name": "House", "band": "6g", "password": "long enough"},
                  {"name": "House", "band": "5g", "password": "short"}, {"name": "House", "band": "5g", "password": None}, {"name": "House", "band": "5g", "password": "with a\nline"}):
        try:
            wifi.wanted_way(air.run, seen, wrong)
            check(f"{wrong} is refused", False)
        except wifi.WifiError:
            pass
    cable = {k: v for k, v in air.settings().items() if not k.startswith("adguard-profiles.")}
    rest = lambda: {k: v for k, v in air.settings().items() if not k.startswith("adguard-profiles.")}
    way = wifi.wanted_way(air.run, seen, {"name": "House", "band": "5g", "password": " it's a \"secret\" "})
    wifi.JOIN = 2
    air.wrong_password = True
    try:
        wifi.switch(air.run, note, keep, way)
        check("a wrong password is said", False)
    except wifi.WifiError as exc:
        check("a wrong password is said, and all is as before", "Is the password right?" in str(exc) and rest() == cable and not note.exists(), (exc, rest()))
    air.wrong_password = False
    said = wifi.switch(air.run, note, keep, way)
    joined = air.settings()
    check("the right one joins", "House" in said and joined.get("wireless.uplink.key") == " it's a \"secret\" " and "network.wan.device" not in joined and not note.exists(), joined)
    now = wifi.as_it_is(air.run, wifi.measure(air.run))
    check("then that radio has the channel of the router in front, and nothing to choose", [(r["joined"], r["channel"], r["suggested"]) for r in now["radios"]] == [(False, 11, 11), (True, 149, 149)], now["radios"])
    wifi.switch(air.run, note, keep, wifi.wanted_way(air.run, seen, {"name": None}))
    check("and back to the cable", rest() == cable, rest())

    ways = {"to Wi-Fi": (cable, way), "to the cable": ({k: v for k, v in joined.items() if not k.startswith("adguard-profiles.")}, {"joined": None, "port": "eth1"})}
    for what, (start, to) in ways.items():
        steps = 0
        while True:
            air.keep(start | {"adguard-profiles.main.wan_port": "eth1"})
            note.unlink(missing_ok=True)
            left = [steps]

            def cut(*command: str, left: list[int] = left, **more: object) -> str:
                if not left[0]:
                    raise PowerCut
                left[0] -= 1
                return air.run(*command, **more)

            try:
                wifi.switch(cut, note, keep, to)
                break
            except PowerCut:
                pass
            if note.exists():
                left[0] = steps  # and again while it goes back
                try:
                    wifi.go_back(cut, note)
                except PowerCut:
                    wifi.go_back(air.run, note)
            if rest() != start:
                check(f"the power goes {what}, at step {steps}: it is as before", False, json.dumps(rest()))
            steps += 1
        check(f"the power goes {what}, at any of {steps} steps: it is as before", steps > 8)


def main() -> int:
    print("Reading")
    got = radio.survey(SURVEY)
    check("the survey: what this router sends itself is not in the way", got.keys() == {2412, 2437} and abs(got[2412]["busy"] - .0746) < .001 and got[2437]["busy"] == .75, got)
    check("the noise", got[2412]["noise"] == -89, got)
    wide = {"ssid": "A", "bssid": "AA", "mhz": 5785, "channel": 157, "signal": -50, "ht_operation": {"channel_width": 2040, "secondary_channel_offset": "above"},
            "vht_operation": {"channel_width": 80, "center_freq_1": 155, "center_freq_2": 0}}
    check("a network of 80 MHz", (radio.network(wide)["low"], radio.network(wide)["high"]) == (5735, 5815), radio.network(wide))
    plain = {"bssid": "BB", "mhz": 2437, "channel": 6, "signal": -70, "ht_operation": {"channel_width": 20, "secondary_channel_offset": "no secondary"}}
    check("one of 20 MHz without a name", (radio.network(plain)["low"], radio.network(plain)["high"], radio.network(plain)["name"]) == (2427, 2447, ""), radio.network(plain))
    check("the channels to choose from", [o["channel"] for o in radio.choices(BAND2, "2g", 20)] == [1, 6, 11]
          and [(o["channel"], o["radar"]) for o in radio.choices(BAND5, "5g", 80)] == [(36, False), (52, True), (100, True), (116, True), (132, True), (149, False)], radio.choices(BAND5, "5g", 80))

    print("Suggesting")
    check("an empty room: the first", radio.suggest(room("2g", 20, []), None) == 1)
    check("and what is in use stays", radio.suggest(room("2g", 20, []), 11) == 11)
    check("away from a strong neighbour", radio.suggest(room("2g", 20, [heard("a", 2412, -45)] * 3 + [heard("b", 2437, -70)]), 1) == 11)
    check("one that covers half of a channel spoils it more than one that shares it",
          radio.suggest(room("2g", 20, [heard("a", 2422, -45), heard("b", 2462, -60)]), None) == 11)
    check("a channel that is busy without a network on it", radio.suggest(room("2g", 20, [], {2412: {"noise": -92, "busy": .8}, 2437: {"noise": -92, "busy": .1}, 2462: {"noise": -92, "busy": .3}}), 1) == 6)
    check("noise", radio.suggest(room("5g", 80, [], {5180: {"noise": -65, "busy": 0}, 5745: {"noise": -95, "busy": 0}}), 36) == 149)
    check("never one with radar", radio.suggest(room("5g", 80, [heard("a", 5180, -40, 80), heard("b", 5745, -40, 80)] * 5), 36) in (36, 149))
    check("no change for a trifle", radio.suggest(room("2g", 20, [heard("a", 2412, -60)]), 1) == 1)
    ways = radio.ways_in("House", [heard("House", 2412, -45), heard("House", 5180, -60, 80), heard("House", 5745, -75, 80), heard("Other", 2412, -50)], {})
    check("to the router in front: 5 GHz, where it is strongest", [(w["band"], w["channel"]) for w in ways] == [("5g", 36), ("2g", 1)], ways)
    ways = radio.ways_in("House", [heard("House", 2412, -55), heard("House", 5180, -88, 80)], {})
    check("too far for 5 GHz: 2.4", ways[0]["band"] == "2g", ways)

    dice, same, sane = random.Random(1), True, True
    for _ in range(2000):
        band = dice.choice(("2g", "5g"))
        networks = [heard(str(i), dice.choice(BAND2 if band == "2g" else BAND5)["mhz"], dice.randint(-95, -30), 20 if band == "2g" else dice.choice((20, 40, 80))) for i in range(dice.randint(0, 25))]
        options = room(band, 20 if band == "2g" else 80, networks)
        dice.shuffle(networks)
        same &= radio.suggest(options, None) == radio.suggest(room(band, 20 if band == "2g" else 80, networks), None)
        stronger = [n | {"signal": min(n["signal"] + 6, -20)} for n in networks]
        sane &= all(b["free"] <= a["free"] for a, b in zip(options, room(band, 20 if band == "2g" else 80, stronger), strict=True)) and all(0 <= o["free"] <= 1 and o["speed"] >= 0 for o in options)
    check("the same measurement gives the same suggestion, in whatever order", same)
    check("and stronger neighbours never leave more time", sane)

    with tempfile.TemporaryDirectory() as folder:
        joining(Path(folder))
    print(f"{failures} failed")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
