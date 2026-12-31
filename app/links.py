"""How each device is connected: by which of the router's ports, or by Wi-Fi.

The kernel's bridge knows behind which of its members it last heard each MAC address."""

from __future__ import annotations

import re
import struct
from pathlib import Path

ENTRY = struct.Struct("=6s2B4x2B2x")  # __fdb_entry in linux/if_bridge.h
WIFI = "wifi"


def read(devices: Path, bridge: str) -> tuple[dict[str, str], set[str]]:
    """What each MAC address is behind, and all that has a connection now: "wifi", or the
    number on a port, or its name where that is not lan and a number. A bridge forgets a
    device that is silent for five minutes."""
    behind, connected = {}, set()
    try:
        for member in (devices / bridge / "brif").iterdir():
            folder = devices / member.name
            name = WIFI if (folder / "phy80211").exists() else re.sub(r"^lan(?=\d+$)", "", member.name)
            behind[int((folder / "brport/port_no").read_text(), 16)] = name
            try:
                if (folder / "carrier").read_text().strip() == "1":
                    connected.add(name)
            except OSError:  # a port that is switched off
                pass
        table = (devices / bridge / "brforward").read_bytes()
    except OSError:  # no bridge, or one that is just being changed
        return {}, connected
    found = {}
    for mac, low, own, high, _ in ENTRY.iter_unpack(table[:len(table) // ENTRY.size * ENTRY.size]):
        if not own and (port := low | high << 8) in behind:
            found[mac.hex(":")] = behind[port]
    return found, connected
