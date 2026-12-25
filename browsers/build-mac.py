#!/usr/bin/env python3
"""Build mac.mobileconfig from the Chrome and Firefox policy files.

    ./build-mac.py            write it
    ./build-mac.py --check    fail if it is out of date

A Mac takes these policies as a configuration profile: one file that the owner
approves in System Settings.
"""

from __future__ import annotations

import json
import plistlib
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "mac.mobileconfig"
NAME = "io.github.faisal-shah.parental-controls.browsers"


def payload(kind: str, identifier: str, title: str, content: object) -> dict:
    """The identifiers stay the same, so a newer profile replaces the older one."""
    return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": identifier,
            "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, identifier)).upper(),
            "PayloadDisplayName": title, "PayloadContent": content}


def build() -> bytes:
    chrome = json.loads((HERE / "chrome-policies.json").read_text())
    firefox = json.loads((HERE / "firefox-policies.json").read_text())["policies"]
    apps = {"com.google.Chrome": chrome,
            "org.mozilla.firefox": {"EnterprisePoliciesEnabled": True, **firefox}}
    settings = [payload("com.apple.ManagedClient.preferences", f"{NAME}.{app}", app,
                        {app: {"Forced": [{"mcx_preference_settings": policies}]}})
                for app, policies in apps.items()]
    profile = payload("Configuration", NAME, "Browser policies", settings)
    profile |= {"PayloadScope": "System", "PayloadDescription":
                "Chrome and Firefox: no private browsing, no DNS over HTTPS, history is kept."}
    return plistlib.dumps(profile)


def main() -> int:
    if sys.argv[1:] == ["--check"]:
        if OUT.read_bytes() != build():
            print("mac.mobileconfig is out of date: run build-mac.py", file=sys.stderr)
            return 1
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    OUT.write_bytes(build())
    return 0


if __name__ == "__main__":
    sys.exit(main())
