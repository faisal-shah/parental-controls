"""A made-up router with two radios among made-up neighbours, for the parts of app/wifi.py: it answers the
commands that this runs as a real one does, and keeps its settings in a file."""

from __future__ import annotations

import json
from pathlib import Path

START = {"network.wan.device": "eth1", "wireless.radio0.channel": "1", "wireless.radio1.channel": "36"}
RADIOS = {"radio0": ("2g", "HT20", "phy0"), "radio1": ("5g", "HE80", "phy1")}
# name, MHz, dBm, width, center of 80 MHz, WPA versions
AROUND = [("House", 2437, -48, 20, 0, [2]), ("House", 5765, -58, 80, 155, [2, 3]), ("Neighbour", 2412, -55, 20, 0, [2]), ("Neighbour", 5180, -66, 80, 42, [2]),
          ("Bäckerei <3", 2412, -71, 20, 0, [2]), ("Flat 7", 2422, -74, 20, 0, [2]), ("Printer", 2462, -86, 20, 0, []), ("", 5220, -70, 80, 42, [3])]
BUSY = {2412: .55, 2437: .3, 2462: .08, 5180: .4, 5200: .35, 5745: .1, 5765: .12}


class Air:
    def __init__(self, file: Path):
        self.file = file
        if not file.exists():
            file.write_text(json.dumps(START))
        self.wrong_password = False

    def run(self, *command: str, given: str | None = None, may_fail: bool = False) -> str:
        match command:
            case ("uci", "-q", "get", name):
                return self.settings().get(name, "")
            case ("uci", "set", what):
                name, _, value = what.partition("=")
                self.keep(self.settings() | {name: value})
            case ("uci", "-q", "delete", name):
                self.keep({k: v for k, v in self.settings().items() if k != name and not k.startswith(f"{name}.")})
            case ("ubus", "call", "network.wireless", "status"):
                joined = self.settings().get("wireless.uplink.device")
                return json.dumps({name: {"up": True, "disabled": False, "config": {"band": band, "htmode": mode}, "interfaces": [
                    {"section": f"default_{name}", "ifname": f"{phy}-ap0", "config": {"mode": "ap"}},
                    *([{"section": "uplink", "ifname": f"{phy}-sta0", "config": {"mode": "sta"}}] if joined == name else [])]} for name, (band, mode, phy) in RADIOS.items()})
            case ("ubus", "call", "network.interface.wan", "status"):
                device = self.settings().get("network.wan.device")
                up = bool(device) or not self.wrong_password
                return json.dumps({"up": up, "uptime": 0, "l3_device": device or "phy1-sta0", "ipv4-address": [{"address": "192.168.10.50", "mask": 24}]})
            case ("ubus", "call", "iwinfo", "phyname", what):
                return json.dumps({"phyname": RADIOS[json.loads(what)["section"]][2]})
            case ("ubus", "call", "iwinfo", "info", what):
                name = next(n for n, r in RADIOS.items() if json.loads(what)["device"].startswith(r[2]))
                channel = int(self.settings()[f"wireless.{name}.channel"])
                return json.dumps({"channel": channel, "frequency": (2407 if name == "radio0" else 5000) + 5 * channel})
            case ("ubus", "call", "iwinfo", "scan", what):
                low = 5000 if "phy1" in what else 0
                return json.dumps({"results": [
                    {**({"ssid": name} if name else {}), "bssid": f"02:00:00:00:00:{i:02X}", "mhz": mhz, "channel": (mhz - (2407 if mhz < 5000 else 5000)) // 5, "signal": signal,
                     "ht_operation": {"channel_width": 20 if width == 20 else 2040, "secondary_channel_offset": "above" if width > 20 else "no secondary"},
                     **({"vht_operation": {"channel_width": width, "center_freq_1": center, "center_freq_2": 0}} if width == 80 else {}),
                     "encryption": {"enabled": bool(wpa), **({"wpa": wpa} if wpa else {})}}
                    for i, (name, mhz, signal, width, center, wpa) in enumerate(AROUND) if low <= mhz < low + 5000]})
            case ("iw", "phy", "phy0", "info"):
                return "".join(f"\t\t\t* {2407 + 5 * n}.0 MHz [{n}] (30.0 dBm)\n" for n in range(1, 12)) + "\t\t\t* 2467.0 MHz [12] (disabled)\n"
            case ("iw", "phy", "phy1", "info"):
                return "".join(f"\t\t\t* {5000 + 5 * n}.0 MHz [{n}] (23.0 dBm){' (radar detection)' if 52 <= n <= 144 else ''}\n" for n in (*range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4)))
            case ("iw", "dev", device, "survey", "dump"):
                low = 5000 if device.startswith("phy1") else 0
                return "".join(f"Survey data from {device}\n\tfrequency:\t\t\t{mhz} MHz\n\tnoise:\t\t\t\t-91 dBm\n\tchannel active time:\t\t100 ms\n\tchannel busy time:\t\t{int(share * 100)} ms\n"
                               for mhz, share in BUSY.items() if low <= mhz < low + 5000)
            case ("cat", _):
                return "02:00:00:00:00:ff"
        return ""

    def settings(self) -> dict[str, str]:
        return json.loads(self.file.read_text())

    def keep(self, settings: dict[str, str]) -> None:
        self.file.write_text(json.dumps(settings))
