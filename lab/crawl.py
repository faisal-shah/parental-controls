#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "orjson", "playwright"]
# ///
"""Visit many content pages and report what each one is missing.

The checklist covers each kind of page once; this covers breadth: every video
is played, every page is scrolled to the end, and each page records the hosts
it asked for, images and frames that did not load, and whether it rendered.

    ./crawl.py khanacademy --discover pages.txt          choose pages (no whitelist)
    ./crawl.py khanacademy --pages pages.txt --open --save open.json
    ./crawl.py khanacademy --pages pages.txt --domains FILE --save listed.json
"""

from __future__ import annotations

import argparse
import importlib
import sys
from pathlib import Path
from urllib.parse import urlsplit

import orjson

from harness import Session
from rules import TEST_DEVICE, read_domains, whitelist


def visit(s: Session, site, url: str) -> dict:
    mark_proxy, mark_failed = len(s.proxy.entries), len(s.failures)
    s.step(urlsplit(url).path)
    result = {"url": url, "ok": True}
    try:
        result["detail"] = site.visit(s, url)
    except Exception as exc:  # any failure of a page is a result
        result["ok"] = False
        result["detail"] = f"{type(exc).__name__}: {str(exc).splitlines()[0][:300]}"
    entries = s.proxy.entries[mark_proxy:]
    result["refused"] = sorted({e["host"] for e in entries if e["verdict"] == "blocked"})
    # Anything else is a fault of the network or the lab, not of the list.
    result["errors"] = sorted({f"{e['host']} {e['verdict']}" for e in entries
                               if e["verdict"] not in ("ok", "blocked")})
    result["hosts"] = sorted({e["host"] for e in entries})
    result["requested"] = sorted({q["host"] for q in s.requests
                                  if q["step"] == s.current_step})
    result["broken_images"] = s.broken_images()
    result["failed"] = sorted({f"{f['host']} {f['type']} {f['error']}"
                               for f in s.failures[mark_failed:]})
    result["frames"] = sorted({urlsplit(f.url).hostname for f in s.page.frames
                               if f.url.startswith("http")})
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("site")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--discover", type=Path, help="write a page list")
    what.add_argument("--pages", type=Path, help="file with one URL per line")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--open", action="store_true", help="no whitelist")
    mode.add_argument("--domains", type=Path, help="file with one domain per line")
    ap.add_argument("--save", type=Path, help="write the result as JSON")
    args = ap.parse_args()
    if args.pages and not (args.open or args.domains):
        ap.error("--pages needs --open or --domains")
    for path in (args.pages, args.domains):
        if path and not path.is_file():
            ap.error(f"no such file: {path}")
    site = importlib.import_module(f"sites.{args.site}")

    if args.discover:
        with Session() as s:
            pages = site.discover(s)
        args.discover.write_text("".join(f"{p}\n" for p in pages))
        print(f"{len(pages)} pages")
        return 0

    domains = read_domains(args.domains) if args.domains else None
    pages = read_domains(args.pages)
    results = []
    with Session(None if domains is None else whitelist(domains, TEST_DEVICE)) as s:
        for i, url in enumerate(pages, 1):
            r = visit(s, site, url)
            results.append(r)
            flag = "ok  " if r["ok"] and not r["broken_images"] else "FAIL"
            print(f"{i:3}/{len(pages)} {flag} {urlsplit(url).path[-70:]:70} {r['detail'][:90]}",
                  flush=True)
            if r["errors"]:
                print("        errors:", ", ".join(r["errors"]), flush=True)
    bad = [r for r in results if not r["ok"] or r["broken_images"]]
    print(f"pages with problems: {len(bad)}/{len(results)}")
    print("hosts refused:", ", ".join(sorted({h for r in results for h in r["refused"]})))
    if args.save:
        args.save.write_bytes(orjson.dumps(
            {"site": args.site, "domains": domains, "pages": results},
            option=orjson.OPT_INDENT_2))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
