#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "playwright"]
# ///
"""Find the outside addresses Khan Academy's programming lessons depend on.

Loads every talk-through, challenge and project with no whitelist and records
what the browser requested and what the lesson code refers to. A sample of
lessons misses libraries that only one unit uses.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError

from harness import Session
from sites import khanacademy as ka

KINDS = ("/pt/", "/pc/", "/pp/")
# An address in lesson code, with the tag or call that loads it.
CODE_REF = re.compile(
    r"""(?:<(?P<tag>[a-zA-Z]+)\b[^<>]*?\b(?:src|href)\s*=|(?P<call>url\(|@import|getJSON\(|\.load\(|loadImage\())"""
    r"""\s*[\\"']*(?:https?:)?//(?P<host>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)""")


def lessons(s: Session) -> list[str]:
    pages: list[str] = []
    for track in ka.PROGRAMMING:
        ka.load(s, f"{ka.BASE}/{track}")
        pages += [ka.BASE + p for p in ka.links(s)
                  if p.startswith(f"/{track}/") and any(k in p for k in KINDS)]
    return list(dict.fromkeys(pages))


def scan(s: Session, url: str) -> dict:
    responses: list = []
    s.page.on("response", responses.append)
    mark = len(s.requests)
    result = {"url": url, "error": "", "code": [], "requested": []}
    try:
        ka.load(s, url)
        ka.editor(s)
        s.page.wait_for_timeout(5000)  # the starting program runs
    except PlaywrightError as exc:
        result["error"] = str(exc).splitlines()[0][:200]
    s.page.remove_listener("response", responses.append)
    refs = set()
    for r in responses:
        if "ContentRouteLessonAndContentData" not in r.url:
            continue
        for m in CODE_REF.finditer(json.dumps(r.json(), ensure_ascii=False)):
            refs.add(f"{m['tag'] or m['call']} {m['host'].lower()}")
    result["code"] = sorted(refs)
    result["requested"] = sorted({q["host"] for q in s.requests[mark:]})
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--save", type=Path, required=True, help="write the result as JSON")
    ap.add_argument("--limit", type=int, help="scan only the first N lessons")
    args = ap.parse_args()
    if args.limit is not None and args.limit < 1:
        ap.error("--limit must be at least 1")
    with Session(None) as s:
        urls = lessons(s)[: args.limit]
    print(len(urls), "lessons", flush=True)
    results = []
    # A fresh browser every 40 lessons keeps its memory use down.
    for start in range(0, len(urls), 40):
        with Session(None) as s:
            for url in urls[start:start + 40]:
                results.append(scan(s, url))
                args.save.write_text(json.dumps(results, indent=1))
        print(f"{len(results)}/{len(urls)}", flush=True)
    for field in ("code", "requested"):
        count = collections.Counter(x for r in results for x in r[field])
        print(f"--- {field} (lessons)")
        for name, n in sorted(count.items()):
            print(f"  {n:4}  {name}")
    print("load errors:", sum(bool(r["error"]) for r in results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
