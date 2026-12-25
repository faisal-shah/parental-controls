#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "orjson", "playwright"]
# ///
"""Does an embedded YouTube player play an arbitrary video under a domain list?

Puts the embed for one video into an allowed page, as any site using YouTube
would, or with --direct opens the embed address itself, then clicks it. Shows
what allowing the player's domains opens up.

    ./youtube_probe.py --page https://www.khanacademy.org/ --allow a.org,b.net
"""

from __future__ import annotations

import argparse
import re
import sys

from harness import Session
from rules import TEST_DEVICE, whitelist

EMBED = """([host, id]) => {
    const f = document.createElement('iframe');
    f.src = `https://${host}/embed/${id}`;
    f.allow = 'autoplay; encrypted-media';
    f.style.cssText = 'position:fixed;left:0;top:0;width:960px;height:540px;z-index:2147483647';
    document.body.append(f);
}"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--page", required=True, help="allowed page to embed into")
    ap.add_argument("--allow", required=True, help="comma-separated domains")
    ap.add_argument("--video", default="jNQXAC9IVRw",
                    help="video id (default: the first YouTube upload)")
    ap.add_argument("--player", default="www.youtube-nocookie.com",
                    choices=["www.youtube-nocookie.com", "www.youtube.com"])
    ap.add_argument("--direct", action="store_true",
                    help="navigate to the embed address instead of embedding it")
    args = ap.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}", args.video):
        ap.error("--video must be an 11-character YouTube id")

    domains = [d for d in args.allow.split(",") if d]
    played = 0.0
    with Session(whitelist(domains, TEST_DEVICE)) as s:
        if args.direct:
            s.page.goto(f"https://{args.player}/embed/{args.video}", wait_until="load")
        else:
            s.page.goto(args.page, wait_until="load")
            s.page.wait_for_timeout(3000)
            s.page.evaluate(EMBED, [args.player, args.video])
        s.page.wait_for_timeout(5000)
        for tick in range(20):
            if tick in (0, 10) and not played:
                size = s.page.viewport_size
                s.page.mouse.click(*((size["width"] / 2, size["height"] / 2)
                                     if args.direct else (480, 270)))
            s.page.wait_for_timeout(1000)
            played = max([p for host, p, width in s.videos() if width], default=0.0)
            if played >= 3:
                break
        text = s.player_text()[:160]
        refused = sorted({e["host"] for e in s.proxy.entries if e["verdict"] != "ok"})
    print(f"video {args.video} via {args.player}: "
          f"{'PLAYS' if played >= 3 else 'does not play'} ({played:.0f} s)")
    if played < 3:
        print("player says:", repr(text))
    print("refused:", ", ".join(refused))
    return 0


if __name__ == "__main__":
    sys.exit(main())
