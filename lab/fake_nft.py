#!/usr/bin/env python3
"""Stands for nft in the tests, which must not come near this computer's firewall.

    fake_nft.py FOLDER ARGUMENT...

It keeps the table that the app loads as FOLDER/table, and lists it as nft does, with
what FOLDER/counters says: [name of the set, MAC or null, address, bytes]. If
FOLDER/refuses is there, it says what is in it and fails.
"""

import json
import re
import sys
from pathlib import Path

folder, args = Path(sys.argv[1]), sys.argv[2:]
table, counters, refuses = folder / "table", folder / "counters", folder / "refuses"
if refuses.exists():
    sys.exit(refuses.read_text())
if args == ["-f", "-"]:
    text = sys.stdin.read()
    counters.unlink(missing_ok=True)
    if "chain forward" in text:
        table.write_text(text)
    else:
        table.unlink(missing_ok=True)
elif args == ["-j", "list", "table", "inet", "adguard_profiles"]:
    if not table.exists():
        sys.exit("Error: No such file or directory")
    text = table.read_text()
    rows = json.loads(counters.read_text()) if counters.exists() else []
    sets = []
    for name in ("off", "known", "up4", "up6", "down4", "down6"):
        found = re.search(rf"set {name} {{.*?elements = {{ (.*?) }}", text) if name in ("off", "known") else None
        elem = found[1].split(", ") if found else [
            {"elem": {"val": {"concat": [mac, ip]} if mac else ip, "counter": {"packets": 1, "bytes": n}}} for kind, mac, ip, n in rows if kind == name]
        sets.append({"set": {"name": name, **({"elem": elem} if elem else {})}})
    print(json.dumps({"nftables": [{"metainfo": {}}, {"table": {"name": "adguard_profiles"}}, *sets]}))
else:
    sys.exit(f"the tests do not know nft {' '.join(args)}")
