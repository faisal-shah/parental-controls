"""The app's rule builder, for testing a domain list on its own."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))

import profiles

read_domains = profiles.read_domains
# The test browser's lookups come from 127.0.0.1.
TEST_DEVICE = "client=127.0.0.1"


def whitelist(domains: list[str], devices: str) -> str:
    if not domains:
        raise ValueError("an empty domain list would not be a whitelist")
    return "\n".join(profiles.whitelist(domains, devices)) + "\n"
