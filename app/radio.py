"""How good each Wi-Fi channel is here, from what the router's radios measure. Only numbers: router.py measures.

A channel's score is the speed that is left on it: what its signal and noise allow, times
the share of the time in which it is free.

    signal    from the network in front, as measured; from the children's devices, TYPICAL
    noise     what the radio measures, and every network that is too weak to wait for, or on
              a neighbouring channel of the 2.4 GHz band, where channels overlap
    free      1 - how long the radio heard others send, or what the networks on it would use
              by experience (LOAD each), whichever is less free: a short look misses much

The same measurement always gives the same suggestion.
"""

from __future__ import annotations

import math
import re

TYPICAL = -60  # dBm, of a phone one or two rooms away
HEARD = -82  # dBm. Above this a radio waits until the other has sent; below, it is noise (IEEE 802.11)
NOISE = -92  # dBm, if the radio does not say
LOAD = .08  # the share of the time that one more network takes
MOST = 10  # bits per hertz with 1024-QAM: a better signal than that needs brings nothing
BETTER = 1.15  # by so much another channel must be better to be worth a change
BANDS = {"2g": (2400, 2500), "5g": (5100, 5900), "6g": (5925, 7200)}
BLOCKS = {20: 1, 40: 2, 80: 4, 160: 8}  # width in MHz: how many channels of 20 MHz


def band_of(mhz: int) -> str:
    return next((b for b, (low, high) in BANDS.items() if low <= mhz <= high), "")


def mhz_of(channel: int, band: str) -> int:
    return 2484 if channel == 14 and band == "2g" else {"2g": 2407, "5g": 5000, "6g": 5950}[band] + 5 * channel


def survey(text: str) -> dict[int, dict]:
    """`iw dev X survey dump`: per frequency the noise, and the share of the time that others were heard."""
    found = {}
    for part in text.split("Survey data from ")[1:]:
        mhz = re.search(r"frequency:\s+(\d+)", part)
        number = lambda name, part=part: int(m[1]) if (m := re.search(rf"{name}:\s+(-?\d+)", part)) else None
        active, busy = number("channel active time"), number("channel busy time")
        own = (number("channel transmit time") or 0) + (number("channel BSS receive time") or 0)
        if mhz and active:
            found[int(mhz[1])] = {"noise": number("noise"), "busy": min(max((busy or 0) - own, 0) / active, 1), "active": active}
    return found


def span(channel_mhz: int, width: int, center: int = 0) -> tuple[float, float]:
    """From where to where a network sends, in MHz. Above 2.4 GHz the wide ones have fixed places."""
    if width == 20 or center:
        middle = center or channel_mhz
        return middle - width / 2, middle + width / 2
    if band_of(channel_mhz) == "2g":
        return channel_mhz - 10, channel_mhz + width - 10
    first = {"5g": 5180 if channel_mhz < 5745 else 5745, "6g": 5955}[band_of(channel_mhz)]
    low = first + (channel_mhz - first) // width * width - 10
    return low, low + width


def network(found: dict) -> dict:
    """One of `ubus call iwinfo scan`."""
    mhz, wide, high = found["mhz"], found.get("vht_operation") or {}, found.get("ht_operation") or {}
    width, center = wide.get("channel_width") or high.get("channel_width") or 20, 0
    if width >= 80 and wide.get("center_freq_1") and band_of(mhz) == "5g":
        width, center = 80, 5000 + 5 * wide["center_freq_1"]
    elif width == 40 or (width not in BLOCKS):
        above = "above" in str(high.get("secondary_channel_offset", ""))
        width, center = 40, mhz + (10 if above else -10)
    low, top = span(mhz, width, center)
    return {"name": found.get("ssid") or "", "bssid": found["bssid"].lower(), "mhz": mhz, "channel": found["channel"], "signal": found["signal"], "low": low, "high": top}


def milliwatts(dbm: float) -> float:
    return 10 ** (dbm / 10)


def score(low: float, high: float, networks: list[dict], measured: dict[int, dict], signal: float = TYPICAL) -> dict:
    """What a network from `low` to `high` MHz would get."""
    here = [m for mhz, m in measured.items() if low < mhz < high]
    noise = milliwatts(max((m["noise"] for m in here if m["noise"]), default=NOISE))
    idle, count = 1.0, 0
    for other in networks:
        common = min(high, other["high"]) - max(low, other["low"])
        if common <= 0:
            continue
        part = common / (other["high"] - other["low"])
        neighbour = band_of(other["mhz"]) == "2g" and abs(other["mhz"] - (low + 10)) >= 5
        if other["signal"] >= HEARD and not neighbour:
            count += 1
            idle *= 1 - LOAD
        else:
            noise += milliwatts(other["signal"]) * part
    free = min(1 - max((m["busy"] for m in here), default=0), idle)
    snr = signal - 10 * math.log10(noise)
    speed = (high - low) * min(math.log2(1 + milliwatts(snr)), MOST) * free
    return {"snr": round(snr), "free": round(free, 2), "networks": count, "speed": round(speed)}


def choices(channels: list[dict], band: str, width: int) -> list[dict]:
    """The channels to choose from, each with what it covers. On 2.4 GHz those three that do not overlap,
    on 5 GHz one for each block. A channel with radar must be left when an aircraft or weather radar is heard."""
    mhz = {c["mhz"]: c for c in channels if band_of(c["mhz"]) == band}
    if band == "2g":
        return [{"channel": n, "low": 2397 + 5 * n, "high": 2417 + 5 * n, "radar": False} for n in (1, 6, 11) if 2407 + 5 * n in mhz]
    found, seen = [], set()
    for one in sorted(mhz):
        low, high = span(one, width)
        block = [m for m in mhz if low < m < high]
        if (low, high) in seen or len(block) < BLOCKS[width]:
            continue
        seen.add((low, high))
        found.append({"channel": mhz[one]["channel"], "low": low, "high": high, "radar": any(mhz[m].get("radar") for m in block)})
    return found


def suggest(options: list[dict], now: int | None) -> int | None:
    """The best channel without radar. The one in use stays unless another is clearly better."""
    fit = [o for o in options if not o["radar"]]
    if not fit:
        return now
    best = max(fit, key=lambda o: (o["speed"], -o["channel"]))
    used = next((o for o in fit if o["channel"] == now), None)
    return now if used and best["speed"] < used["speed"] * BETTER else best["channel"]


def ways_in(name: str, networks: list[dict], measured: dict[int, dict]) -> list[dict]:
    """The bands on which the network in front can be used, the best first. Its channel is that router's choice."""
    best: dict[str, dict] = {}
    for one in networks:
        band = band_of(one["mhz"])
        if one["name"] == name and (band not in best or one["signal"] > best[band]["signal"]):
            others = [n for n in networks if n["name"] != name]
            best[band] = {"band": band, "lock": one.get("lock"), "channel": one["channel"], "signal": one["signal"], **score(one["low"], one["high"], others, measured, one["signal"])}
    return sorted(best.values(), key=lambda w: (-w["speed"], w["band"]))
