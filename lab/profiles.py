#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Can AdGuard Home give each device a mode and switch it while running?

A mode is a client tag plus that client's own settings. The rules stay loaded
and apply only to devices with the tag, so a switch is one clients/update call.
Three devices are three loopback source addresses.
  study   only the whitelist
  kid     the normal blocklists, a list of its own, and its own blocked services
  off     nothing filtered

HNW_AGH=v1.0.3:SHA256 with a fresh HNW_STATE tests another AdGuard version.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from pathlib import Path

import dns.message
import dns.query

import agh
from rule_forms import fake_upstream
from rules import STUDY_MODE, read_domains, whitelist

if "HNW_AGH" in os.environ:
    version, agh.AGH_SHA256 = os.environ["HNW_AGH"].split(":")
    agh.AGH_URL = agh.AGH_URL.replace(agh.AGH_VERSION, version)

STUDY = read_domains(Path(__file__).resolve().parent.parent / "whitelist/study-mode.txt")
RULES = whitelist(STUDY, STUDY_MODE) + "||kidlist.example^$ctag=user_regular\n"
MODES = {
    "study": {"tags": ["user_child"], "use_global_settings": True,
              "use_global_blocked_services": True, "blocked_services": []},
    "kid": {"tags": ["user_regular"], "use_global_settings": True,
            "use_global_blocked_services": False,
            "blocked_services": ["discord", "tiktok", "reddit"]},
    "off": {"tags": ["user_admin"], "use_global_settings": False,
            "filtering_enabled": False, "parental_enabled": False,
            "safebrowsing_enabled": False, "safe_search": {"enabled": False},
            "use_global_blocked_services": False, "blocked_services": []},
}
DEVICES = {"tablet": "127.0.0.2", "laptop": "127.0.0.3", "phone": "127.0.0.4"}
# What each name should do in each mode.
EXPECTED = {
    "www.khanacademy.org": {"study": "open", "kid": "open", "off": "open"},
    "games.example": {"study": "blocked", "kid": "open", "off": "open"},
    "kidlist.example": {"study": "blocked", "kid": "blocked", "off": "open"},
    "discord.com": {"study": "blocked", "kid": "blocked", "off": "open"},
    "reddit.com": {"study": "blocked", "kid": "blocked", "off": "open"},
    "ads.doubleclick.net": {"study": "blocked", "kid": "blocked", "off": "open"},
    "google.com": {"study": "safesearch", "kid": "open", "off": "open"},
    "www.google.com": {"study": "safesearch", "kid": "safesearch", "off": "open"},
}


def client(device: str, mode: str) -> dict:
    return {"name": device, "ids": [DEVICES[device]], "upstreams": [], **MODES[mode]}


def answer(server: agh.TestAGH, name: str, source: str) -> str:
    query = dns.message.make_query(name, "A")
    reply = dns.query.udp(query, "127.0.0.1", port=server.dns_port, source=source, timeout=10)
    text = " ".join(rr.to_text() for rrset in reply.answer for rr in rrset)
    if "0.0.0.0" in text:
        return "blocked"
    return "safesearch" if "forcesafesearch" in text else "open"


def check(server: agh.TestAGH, modes: dict[str, str]) -> int:
    """Print what every device gets; return how many answers are wrong."""
    wrong = 0
    print("".join(f"{f'{d}: {m}':>17}" for d, m in modes.items()))
    for name, expected in EXPECTED.items():
        got = {d: answer(server, name, DEVICES[d]) for d in modes}
        wrong += sum(got[d] != expected[m] for d, m in modes.items())
        print("".join(f"{a:>17}" for a in got.values()), " ", name)
    return wrong


def main() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=fake_upstream, args=(sock,), daemon=True).start()
    upstream = f"127.0.0.1:{sock.getsockname()[1]}"
    rounds = [dict(zip(DEVICES, order, strict=True)) for order in
              (("study", "kid", "off"), ("kid", "off", "study"), ("off", "study", "kid"))]
    wrong = 0
    with agh.TestAGH(RULES, [upstream]) as server:
        print("AdGuard Home", server.api("status")["version"])
        for device in DEVICES:
            server.api("clients/add", client(device, rounds[0][device]))
        for modes in rounds:
            for device, mode in modes.items():
                started = time.monotonic()
                server.api("clients/update", {"name": device, "data": client(device, mode)})
                spent = (time.monotonic() - started) * 1000
            print(f"\nlast switch took {spent:.0f} ms")
            wrong += check(server, modes)
    print(f"\n{wrong} wrong answers")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
