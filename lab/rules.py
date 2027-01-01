"""The app's rule builder, for testing a domain list on its own."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))

import profiles

# The test browser's lookups come from 127.0.0.1.
TEST_DEVICE = "client=127.0.0.1"


def read_domains(path: Path) -> list[str]:
    """One domain or page per line; "#" starts a comment."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def whitelist(domains: list[str], devices: str) -> str:
    if not domains:
        raise ValueError("an empty domain list would not be a whitelist")
    return "\n".join(profiles.whitelist(domains, devices)) + "\n"
