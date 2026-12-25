#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Ask the test AdGuard what a domain list does to specific names.

    ./resolve.py --domains ../whitelist/khanacademy/domains.txt www.youtube.com support.khanacademy.org

Prints each name, whether it gets an address, and the CNAMEs on the way.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import dns.rdatatype

from agh import TestAGH
from rules import TEST_DEVICE, read_domains, whitelist


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domains", type=Path, required=True)
    ap.add_argument("names", nargs="+")
    args = ap.parse_args()
    if not args.domains.is_file():
        ap.error(f"no such file: {args.domains}")

    with TestAGH(whitelist(read_domains(args.domains), TEST_DEVICE)) as agh:
        for name in args.names:
            answer = agh.query(name).answer
            cnames = [rr.target.to_text().rstrip(".") for rrset in answer
                      if rrset.rdtype == dns.rdatatype.CNAME for rr in rrset]
            addresses = [rr.to_text() for rrset in answer
                         if rrset.rdtype == dns.rdatatype.A for rr in rrset]
            if "0.0.0.0" in addresses:
                verdict = "blocked"
            else:
                verdict = "resolves" if addresses else "no address"
            via = f"  via {' -> '.join(cnames)}" if cnames else ""
            print(f"{name:42} {verdict:10}{via}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
