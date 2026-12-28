#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["tldextract"]
# ///
"""Sort the domains of a recording, to make a service's list from them.

    ./sort.py khan-academy.json                       show them, in groups
    ./sort.py khan-academy.json --save khan.txt       and write a list to edit
    ./sort.py laptop.json mac.json                    several recordings of one site
    ./sort.py PCAPdroid.csv --app Zoom                an Android app
    ./sort.py App_Privacy_Report.ndjson --app us.zoom.videomeetings

It reads the extension's files, PCAPdroid's CSV export and the App Privacy Report of
an iPhone or iPad, and sees by itself which one a file is.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import time
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

import tldextract

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "app"))

import profiles

AD_LIST = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"  # as on the router
CACHE = Path.home() / ".cache" / "site-recorder" / "ad-list.txt"
WEEK = 7 * 24 * 3600
# With the list of endings that comes with it. An ending under which anyone can have a
# name, such as web.app or s3.amazonaws.com, counts as one.
ending = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

GROUPS = {
    "own": "The site's own",
    "asked": "Asked for by the site",
    "shared": "Asked for by the site, and opens more than this site",
    "pages": "Other sites opened in the tab: to sign in, or by following a link",
    "failed": "Failed every time while recording",
    "ads": "On AdGuard's ad list: stays blocked even when listed",
    "beyond": "Asked for only by other sites or by ads",
}


class Unreadable(Exception):
    pass


@dataclass
class Row:
    """What is known of one domain, or of several that one entry of a list covers."""
    by: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    times: int = 0
    background: int = 0
    failed: int = 0
    first: str = ""
    last: str = ""
    hosts: set[str] = field(default_factory=set)

    def add(self, other: Row) -> None:
        for name in ("by", "kinds", "hosts"):
            getattr(self, name).update(getattr(other, name))
        for name in ("times", "background", "failed"):
            setattr(self, name, getattr(self, name) + getattr(other, name))
        self.first = min(filter(None, (self.first, other.first)), default="")
        self.last = max(self.last, other.last)


# Reading

def read_recording(data: dict) -> list[Row]:
    return [Row(set(d["by"]), set(d["kinds"]), d["times"], d["background"], sum(d["errors"].values()), d["first"], d["last"], {d["domain"]})
            for d in data["domains"]]


def of_app(rows: list[tuple[tuple[str, ...], Row]], app: str | None) -> list[Row]:
    """Those of one app. Each comes with the names that its app goes by."""
    names = Counter(names for names, _ in rows)
    wanted = {n for n in names if app and app.casefold() in map(str.casefold, n)}
    if len(names) > 1 and not wanted or app and not wanted:
        listed = "\n".join(f"  {' / '.join(filter(None, n)):50} {count(c, 'line')}" for n, c in names.most_common())
        raise Unreadable(f"{f'It has no app called {app}' if app else 'It has several apps'}. Name one of these with --app:\n{listed}")
    return [row for n, row in rows if not wanted or n in wanted]


def read_pcapdroid(text: str, app: str | None) -> list[Row]:
    return of_app([((r["App"], r["PackageName"]),
                    Row({r["App"]}, {r["Proto"]}, 1, 0, int(r["Status"] in ("Unreachable", "Error")), r["FirstSeen"], r["LastSeen"], {r["Info"].lower()}))
                   for r in csv.DictReader(io.StringIO(text))], app)


def read_privacy_report(lines: list[dict], app: str | None) -> list[Row]:
    return of_app([((d["bundleID"],), Row({d["context"] or d["bundleID"]}, {"network"}, d["hits"], 0, 0, d["firstTimeStamp"], d["timeStamp"], {d["domain"].lower()}))
                   for d in lines if d.get("type") == "networkActivity"], app)


def read(path: Path, app: str | None) -> tuple[str, list[Row]]:
    """The recording's name and its rows."""
    try:
        text = path.read_text(encoding="utf-8-sig")
        if text.startswith("IPProto,"):
            return app or path.stem, read_pcapdroid(text, app)
        try:
            data = json.loads(text)
            if "site-recording" in data:
                return data["name"], read_recording(data)
            lines = [data]
        except json.JSONDecodeError:
            lines = [json.loads(line) for line in text.splitlines() if line.strip()]
        if any(d.get("type") in ("networkActivity", "access") for d in lines):
            return app or path.stem, read_privacy_report(lines, app)
    except Unreadable as exc:
        raise Unreadable(f"{path}: {exc}") from exc
    except OSError as exc:
        raise Unreadable(f"{path}: {exc.strerror}") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Unreadable(f"{path}: not a recording, a PCAPdroid CSV file or an App Privacy Report, or a damaged one ({type(exc).__name__}: {exc})") from exc
    raise Unreadable(f"{path}: not a recording, a PCAPdroid CSV file or an App Privacy Report")


# Judging

def ad_rules(text: str) -> Callable[[str], bool]:
    """Whether an AdGuard DNS list blocks a name. Rules for addresses are left out."""
    plain: dict[bool, set[str]] = {True: set(), False: set()}
    forms: dict[bool, list[str]] = {True: [], False: []}
    lines = {line.strip() for line in text.splitlines()}
    for line in lines:
        rule, _, options = line.removeprefix("@@").partition("$")
        if not rule or line[0] in "!#" or rule[0] == "/" or options not in ("", "important") or f"{line}$badfilter" in lines:
            continue
        allows = line.startswith("@@")
        if m := re.fullmatch(r"\|\|([\w.-]+)\^\|?", rule):
            plain[allows].add(m[1])
            continue
        start = r"(?:^|\.)" if rule.startswith("||") else "^" if rule[0] == "|" else ""
        form = re.escape(rule.strip("|")).replace(r"\*", ".*").replace(r"\^", "$")
        forms[allows].append(start + form + ("$" if rule.endswith("|") else ""))
    patterns = {allows: re.compile("|".join(f"(?:{f})" for f in forms[allows]) or r"(?!)") for allows in forms}

    def hit(name: str, allows: bool) -> bool:
        return bool(profiles.covers(plain[allows], name) or patterns[allows].search(name))

    return lambda name: hit(name, False) and not hit(name, True)


def ad_list() -> str:
    if not CACHE.exists() or time.time() - CACHE.stat().st_mtime > WEEK:
        try:
            with urllib.request.urlopen(AD_LIST, timeout=30) as reply:
                text = reply.read().decode()
        except OSError as exc:
            if not CACHE.exists():
                raise Unreadable(f"Cannot fetch AdGuard's ad list from {AD_LIST}: {exc}") from exc
            print(f"Using the ad list of {time.strftime('%Y-%m-%d', time.localtime(CACHE.stat().st_mtime))}; no newer one: {exc}", file=sys.stderr)
        else:
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_text(text)
    return CACHE.read_text()


def read_shared() -> dict[str, str]:
    lines = (line.partition("#") for line in (HERE / "shared.txt").read_text().splitlines())
    return {name.strip(): what.strip() for name, _, what in lines if name.strip()}


def site_of(host: str) -> str:
    found = ending(host)
    if not found.suffix:  # an ending that is not on the list
        return ".".join(host.split(".")[-2:])
    return found.top_domain_under_public_suffix or host


def sharing(host: str, shared: dict[str, str]) -> str | None:
    """The line of shared.txt for it. None where the host is one customer's own name."""
    names = {line.removeprefix("*."): line for line in shared}
    above = profiles.covers(names, host)
    return names[above] if above and not site_of(host).endswith(f".{above}") else None


def entry_for(host: str, shared: dict[str, str]) -> str:
    """The line that a list needs for it: the whole site, unless that opens too much."""
    above = sharing(host, shared)
    if above and above.startswith("*."):
        return above.removeprefix("*.")
    return host if above else site_of(host)


@dataclass
class Sorted:
    sites: list[str]
    groups: dict[str, dict[str, Row]]
    nameless: Row  # connections to an address, which no list of names can allow or block


def sort(recordings: Iterable[list[Row]], sites: list[str], is_ad: Callable[[str], bool], shared: dict[str, str]) -> Sorted:
    entries: dict[str, Row] = {}
    ads: dict[str, Row] = {}
    nameless = Row()
    found = []
    for rows in recordings:
        named = []
        for row in rows:
            if profiles.DOMAIN.fullmatch(*row.hosts):
                named.append(row)
            else:
                nameless.add(row)
        if pages := [r for r in named if "page" in r.kinds]:
            found.append(site_of(*min(pages, key=lambda r: r.first).hosts))  # where Record was tapped
        for row in named:
            [host] = row.hosts
            into, key = (ads, host) if is_ad(host) else (entries, entry_for(host, shared))
            into.setdefault(key, Row()).add(row)
    sites = sites or list(dict.fromkeys(found))

    def kind(key: str, row: Row) -> str:
        if any(profiles.covers(sites, h) for h in row.hosts):
            return "own"
        if row.failed >= row.times:
            return "failed"
        if "page" in row.kinds:
            return "pages"
        return "shared" if sharing(key, shared) else "asked"

    kinds = {key: kind(key, row) for key, row in entries.items()}
    if sites:
        # What the site asks for, what that asks for, and so on, but not through ads or other sites
        reached: set[str] = set()
        new = {h for key, row in entries.items() if kinds[key] == "own" for h in row.hosts}
        while new:
            reached |= new
            new = {h for key, row in entries.items() if kinds[key] != "pages" and (row.by & reached or not row.by) for h in row.hosts} - reached
        for key, row in entries.items():
            if kinds[key] in ("asked", "shared", "failed") and not row.hosts & reached:
                kinds[key] = "beyond"
    groups = {g: {key: row for key, row in sorted(entries.items(), key=lambda e: -e[1].times) if kinds[key] == g} for g in GROUPS}
    groups["ads"] = dict(sorted(ads.items(), key=lambda e: -e[1].times))
    return Sorted(sites, groups, nameless)


# Showing

def count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def some(names: Iterable[str], most: int = 4) -> str:
    names = sorted(names)
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def notes(key: str, row: Row, shared: dict[str, str], services: Iterable) -> list[str]:
    said = [f"{some(row.kinds, 9)}; {count(row.times, 'time')}"]
    if row.by:
        said.append(f"asked for by {some(row.by)}")
    if row.background:
        said.append(f"{row.background} of them matched by site, not by tab")
    if row.failed:
        said.append(f"{row.failed} failed")
    if above := sharing(key, shared):
        said.append(f"opens {shared[above]}")
    if allowing := [s.name for s in services if any(profiles.covers(s.domains, h) for h in row.hosts)]:
        said.append(f"allowed already by {', '.join(allowing)}")
    return said


def report(name: str, result: Sorted, shared: dict[str, str], services: Iterable) -> str:
    rows = [row for group in result.groups.values() for row in group.values()]
    lines = [f"{name}: {count(sum(len(r.hosts) for r in rows), 'domain')}, {min(r.first for r in rows)[:10]} to {max(r.last for r in rows)[:10]}"]
    if result.sites:
        lines.append(f"The site is {', '.join(result.sites)}. If not, name it with --site.")
    for group, title in GROUPS.items():
        if not result.groups[group]:
            continue
        lines += ["", title]
        for key, row in result.groups[group].items():
            lines.append(f"  {key}")
            if row.hosts != {key}:
                lines.append(f"      as {some(row.hosts)}")
            lines += [f"      {note}" for note in notes(key, row, shared, services)]
    if result.nameless.times:
        lines += ["", f"{count(result.nameless.times, 'connection')} went to an address without a name. No list of domains can allow or block those."]
    return "\n".join(lines)


def list_text(name: str, result: Sorted, shared: dict[str, str], services: Iterable) -> str:
    """A list in which the site's own are on and the others wait behind a "#"."""
    lines = [f"# {name}", "# One domain per line; each includes its subdomains.",
             "# To allow one of those behind a #, take that # away. Delete the rest."]
    for group, title in GROUPS.items():
        if result.groups[group] and group not in ("ads", "beyond"):
            lines += ["", f"# {title}"]
            lines += [f"{'' if group == 'own' else '#'}{key:43} # {'; '.join(notes(key, row, shared, services))}"
                      for key, row in result.groups[group].items()]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", type=Path, metavar="FILE")
    ap.add_argument("--site", action="append", default=[], metavar="DOMAIN", help="the site's own domain, if the first page was another's; can be repeated")
    ap.add_argument("--app", help="which app, for a phone's file that has several")
    ap.add_argument("--save", type=Path, metavar="FILE", help="write a list to edit; it must not exist yet")
    args = ap.parse_args()
    if wrong := [s for s in args.site if not profiles.DOMAIN.fullmatch(s)]:
        ap.error(f"--site: {wrong[0]} is not a domain such as example.com")
    try:
        read_files = [read(path, args.app) for path in args.files]
        if not any(rows for _, rows in read_files):
            raise Unreadable(f"{args.files[0]}: it has no domains")
        shared, services = read_shared(), profiles.Profiles.load().allowed.values()
        result = sort([rows for _, rows in read_files], args.site, ad_rules(ad_list()), shared)
        name = read_files[0][0]
        print(report(name, result, shared, services))
        if args.save:
            with args.save.open("x") as out:
                out.write(list_text(name, result, shared, services))
            print(f"\nWritten: {args.save}")
    except FileExistsError:
        print(f"{args.save} exists already. Choose another name, or delete it first.", file=sys.stderr)
        return 1
    except Unreadable as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
