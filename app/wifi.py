"""The router's radios, as root and only when asked: measure the channels, change one, and use
the Wi-Fi of the router in front instead of a cable. What is best is worked out in radio.py.

To measure, a radio leaves its channel for a few seconds, and what is on it waits.

A radio has one channel for all it does. One that is joined to the router in front has that
router's channel, also for the devices of this one, and carries everything twice.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from pathlib import Path

import radio

ROUNDS = 2  # times to listen on each channel: what others send comes and goes
START = 20  # seconds, for the radios after a change
JOIN = 60  # seconds, to join the router in front and get an address from it
UPLINK = "uplink"  # the section in /etc/config/wireless
LOCKS = {(2,): "psk2", (3,): "sae", (2, 3): "sae-mixed", (1, 2): "psk-mixed"}
NOTHING = {"at": None, "radios": [], "networks": [], "ways": []}  # measured yet
Run = Callable[..., str]


class WifiError(Exception):
    """A reason to show to the person."""


def get(run: Run, name: str) -> str:
    return run("uci", "-q", "get", name, may_fail=True)


def channels(text: str) -> list[dict]:
    """`iw phy X info`: what this radio may use in this country."""
    found = []
    for mhz, number, rest in re.findall(r"^\s*\* (\d+)(?:\.\d+)? MHz \[(\d+)\](.*)$", text, re.MULTILINE):
        if "disabled" not in rest and "no IR" not in rest:
            found.append({"mhz": int(mhz), "channel": int(number), "radar": "radar" in rest})
    return found


def radios(run: Run) -> list[dict]:
    """Those that are on, with the interface to measure through."""
    found = []
    for name, state in json.loads(run("ubus", "call", "network.wireless", "status")).items():
        mine = [i for i in state["interfaces"] if i.get("ifname")]
        if not state["up"] or not mine or state["config"].get("band") not in radio.BANDS:
            continue
        ap = next((i for i in mine if i["config"]["mode"] == "ap"), mine[0])
        phy = json.loads(run("ubus", "call", "iwinfo", "phyname", json.dumps({"section": name})))["phyname"]
        band, mode = state["config"]["band"], state["config"].get("htmode", "HT20")
        width = 20 if band == "2g" else min(int(re.sub(r"\D", "", mode) or 20), 80)
        found.append({"id": name, "band": band, "width": width, "device": ap["ifname"], "phy": phy, "joined": any(i["section"] == UPLINK for i in mine),
                      "own": [run("cat", f"/sys/class/net/{i['ifname']}/address") for i in mine]})
    return found


def add(sums: dict[int, dict], more: dict[int, dict]) -> None:
    for mhz, one in more.items():
        was = sums.get(mhz)
        total = one["active"] + (was["active"] if was else 0)
        busy = (one["busy"] * one["active"] + (was["busy"] * was["active"] if was else 0)) / total
        sums[mhz] = {"noise": one["noise"] or (was or {}).get("noise"), "busy": busy, "active": total}


def there(run: Run) -> bool:
    """Whether this router has a radio that is switched on."""
    return any(not state["disabled"] for state in json.loads(run("ubus", "call", "network.wireless", "status", may_fail=True) or "{}").values())


def started(run: Run) -> bool:
    """Wait until every radio that is on has its network."""
    end = time.monotonic() + START
    while len(radios(run)) < sum(not s["disabled"] for s in json.loads(run("ubus", "call", "network.wireless", "status")).values()):
        if time.monotonic() > end:
            return False  # one may be waiting for radar, or broken
        time.sleep(1)
    return True


def reload(run: Run) -> str:
    run("/sbin/wifi", "reload")
    time.sleep(2)  # until then the old one still shows
    if started(run):
        return "The channel is changed."
    return "The channel is changed. One Wi-Fi is not back yet: on a channel with radar it listens first, for a minute or longer."


def measure(run: Run) -> dict:
    """Listen, and work out the scores of all channels of each radio."""
    started(run)
    if not (all_radios := radios(run)):
        raise WifiError("The Wi-Fi of this router is not on, so it cannot listen.")
    found, networks = [], {}
    own = {address for one in all_radios for address in one["own"]}
    for one in all_radios:
        measured: dict[int, dict] = {}
        for _ in range(ROUNDS):
            said = json.loads(run("ubus", "call", "iwinfo", "scan", json.dumps({"device": one["device"]})) or "{}")
            for network in said.get("results", []):
                heard = radio.network(network) | {"lock": LOCKS.get(tuple(network.get("encryption", {}).get("wpa", [])), "none")}
                if heard["bssid"] not in own and heard["signal"] >= networks.get(heard["bssid"], heard)["signal"]:
                    networks[heard["bssid"]] = heard
            add(measured, radio.survey(run("iw", "dev", one["device"], "survey", "dump")))
        found.append((one, measured))
    near = sorted(networks.values(), key=lambda n: (-n["signal"], n["bssid"]))
    shown = []
    for one, measured in found:
        info = json.loads(run("ubus", "call", "iwinfo", "info", json.dumps({"device": one["device"]})))
        options = [o | radio.score(o["low"], o["high"], near, measured)
                   for o in radio.choices(channels(run("iw", "phy", one["phy"], "info")), one["band"], one["width"])]
        now = next((o["channel"] for o in options if o["low"] < info.get("frequency", 0) < o["high"]), info.get("channel"))
        shown.append({"id": one["id"], "band": one["band"], "width": one["width"], "channel": now, "joined": one["joined"], "options": options,
                      "suggested": now if one["joined"] else radio.suggest(options, now)})
    everywhere = {mhz: one for _, measured in found for mhz, one in measured.items()}
    ways = [{"name": name, "bands": [w for w in radio.ways_in(name, near, everywhere) if any(r["band"] == w["band"] for r in shown)]}
            for name in dict.fromkeys(n["name"] for n in near if n["name"])]
    return {"at": int(time.time()), "radios": shown, "networks": [{k: n[k] for k in ("name", "mhz", "low", "high", "signal")} for n in near],
            "ways": [w for w in ways if w["bands"]]}


def tune(run: Run) -> dict:
    """Put each radio on the best channel, as the router does by itself only until it is in use."""
    seen = measure(run)
    if better := suggested(seen):
        set_channels(run, seen, better)
        reload(run)
    return seen


def as_it_is(run: Run, seen: dict | None) -> dict | None:
    """What was measured, with the channels that are set now. None for a router without Wi-Fi."""
    if not there(run):
        return None
    if not seen:
        return NOTHING
    mine = joined(run)
    band = next((r["band"] for r in seen["radios"] if r["id"] == mine["radio"]), None)
    way = next((b for w in seen["ways"] if w["name"] == mine["name"] for b in w["bands"] if b["band"] == band), None)
    for one in seen["radios"]:
        one["joined"] = one["id"] == mine["radio"]
        channel = way["channel"] if one["joined"] and way else get(run, f"wireless.{one['id']}.channel")
        if str(channel).isdecimal():
            covers = next((o["channel"] for o in one["options"] if o["low"] < radio.mhz_of(int(channel), one["band"]) < o["high"]), int(channel))
            one["channel"] = covers
        one["suggested"] = one["channel"] if one["joined"] else radio.suggest(one["options"], one["channel"])
    return seen


# The internet by the Wi-Fi of the router in front, or by cable

def joined(run: Run) -> dict:
    return {"name": get(run, f"wireless.{UPLINK}.ssid") or None, "radio": get(run, f"wireless.{UPLINK}.device") or None}


def uplink(run: Run) -> dict:
    """How the internet comes in now. `port` is where the cable goes, kept in this app's settings while it is not used."""
    name = get(run, f"wireless.{UPLINK}.ssid")
    return {"joined": {k: get(run, f"wireless.{UPLINK}.{k}") for k in ("device", "ssid", "encryption", "key")} if name else None,
            "port": get(run, "network.wan.device") or get(run, "adguard-profiles.main.wan_port")}


def use(run: Run, way: dict) -> None:
    """Set it so. Done twice, it is the same."""
    run("uci", "set", f"adguard-profiles.main.wan_port={way['port']}")
    run("uci", "commit", "adguard-profiles")
    run("uci", "-q", "delete", f"wireless.{UPLINK}", may_fail=True)
    run("uci", "-q", "delete", "network.wan.device", may_fail=True)
    if way["joined"]:
        for key, value in {None: "wifi-iface", "mode": "sta", "network": "wan", **way["joined"]}.items():
            run("uci", "set", f"wireless.{UPLINK}{'.' + key if key else ''}={value}")
    else:
        run("uci", "set", f"network.wan.device={way['port']}")
    for config in ("network", "wireless"):
        run("uci", "commit", config)
    run("/etc/init.d/network", "reload")


def connected(run: Run, way: dict, since: float) -> bool:
    """Whether the way out is this one, and came up since then: right after a change it is still the old one."""
    now = json.loads(run("ubus", "call", "network.interface.wan", "status"))
    return bool(now["up"] and now.get("ipv4-address") and (now.get("l3_device") == way["port"]) != bool(way["joined"])
                and now["uptime"] <= time.monotonic() - since)


def wanted_way(run: Run, seen: dict, request: dict) -> dict:
    """What a request to join asks for, checked."""
    port = uplink(run)["port"]
    if request.get("name") is None:
        return {"joined": None, "port": port}
    band = next((b for w in seen["ways"] if w["name"] == request["name"] for b in w["bands"] if b["band"] == request.get("band")), None)
    one = next((r for r in seen["radios"] if band and r["band"] == band["band"]), None)
    if not one:
        raise WifiError("That Wi-Fi was not there when this router last listened. Listen again.")
    lock = band["lock"]
    key = request.get("password") if lock != "none" else ""
    if not isinstance(key, str) or (lock != "none" and not 8 <= len(key) <= 63) or not key.isprintable():
        raise WifiError("The password of a Wi-Fi has 8 to 63 characters.")
    return {"joined": {"device": one["id"], "ssid": request["name"], "encryption": lock, "key": key}, "port": port}


def switch(run: Run, note: Path, keep: Callable[[str], None], way: dict) -> str:
    """Try it, and go back if it brings no internet. Noted first: a power cut goes back too."""
    keep(json.dumps(uplink(run)))
    since = time.monotonic()
    use(run, way)
    while time.monotonic() < since + JOIN:
        time.sleep(1)
        if connected(run, way, since):
            note.unlink()
            return f"The internet now comes by {'the Wi-Fi ' + way['joined']['ssid'] if way['joined'] else 'cable'}."
    go_back(run, note)
    if way["joined"]:
        raise WifiError(f"{way['joined']['ssid']} did not let this router in within a minute, so it is as before. Is the password right?")
    raise WifiError("No router answered on the cable within a minute, so it is as before. Is it in the port for the internet?")


def go_back(run: Run, note: Path) -> None:
    use(run, json.loads(note.read_text()))
    note.unlink()


def set_channels(run: Run, seen: dict, wanted: dict[str, int]) -> None:
    """Checked, and written; `wifi reload` makes them so."""
    for name, channel in wanted.items():
        one = next((r for r in seen["radios"] if r["id"] == name), None)
        if not one or one["joined"] or channel not in [o["channel"] for o in one["options"]]:
            raise WifiError("That channel cannot be chosen now. Listen again.")
    for name, channel in wanted.items():
        run("uci", "set", f"wireless.{name}.channel={channel}")
    run("uci", "commit", "wireless")


def suggested(seen: dict) -> dict[str, int]:
    return {r["id"]: r["suggested"] for r in seen["radios"] if not r["joined"] and r["suggested"] not in (None, r["channel"])}
