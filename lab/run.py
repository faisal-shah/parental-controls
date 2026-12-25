#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "orjson", "playwright"]
# ///
"""Run a site's checklist in the sandbox under a whitelist, and record traffic.

    ./run.py khanacademy --open                  everything allowed (reference)
    ./run.py khanacademy --domains FILE          only the domains in FILE
    ./run.py khanacademy --allow a.org,b.net     only these domains

Each run uses a fresh AdGuard, proxy and browser profile.
"""

from __future__ import annotations

import argparse
import importlib
import sys
import time
from collections import Counter
from pathlib import Path

import orjson

from harness import Session
from rules import TEST_DEVICE, read_domains, whitelist

LAB = Path(__file__).resolve().parent


def hosts_table(s: Session) -> dict:
    """Everything requested, per host: verdict, resource types and triggers."""
    table: dict[str, dict] = {}

    def row(host: str) -> dict:
        return table.setdefault(host, {
            "verdicts": Counter(), "steps": set(), "types": Counter(),
            "frames": set(), "initiators": set(), "examples": [], "agh": set(),
            "errors": set()})

    for e in s.proxy.entries:
        r = row(e["host"])
        r["verdicts"][e["verdict"]] += 1
        r["steps"].add(e["step"])
        if e["error"]:
            r["errors"].add(f"{e['error']} after {e['seconds']} s")
    for q in s.requests:
        r = row(q["host"])
        r["types"][q["type"]] += 1
        r["frames"].add(q["frame"].split("?")[0][:90])
        if len(r["examples"]) < 4 and q["url"] not in r["examples"]:
            r["examples"].append(q["url"])
    for i in s.initiators:
        if i["by"]:
            row(i["host"])["initiators"].add(i["by"][:110])
    for entry in s.querylog:
        name = entry["question"]["name"]
        if name in table and entry["reason"] != "NotFilteredNotFound":
            rules = ",".join(r["text"][:60] for r in entry.get("rules", [])
                             if r.get("filter_list_id") != 1000001)
            table[name]["agh"].add(f"{entry['reason']} {rules}".strip())
    return {host: {k: sorted(v) if isinstance(v, set) else v for k, v in r.items()}
            for host, r in sorted(table.items())}


def run(site: str, domains: list[str] | None, only: list[str] | None = None,
        stop_early: bool = False) -> dict:
    """One fresh run. domains=None means no whitelist."""
    checks = importlib.import_module(f"sites.{site}").CHECKS
    rules = None if domains is None else whitelist(domains, TEST_DEVICE)
    results = {}
    started = time.time()
    with Session(rules) as s:
        for name, check in checks.items():
            if only and name not in only:
                continue
            s.step(name)
            t = time.monotonic()
            try:
                ok, detail = True, check(s)
            except Exception as exc:  # any failure of a check is a result
                ok, detail = False, f"{type(exc).__name__}: {str(exc).splitlines()[0][:300]}"
            results[name] = {"ok": ok, "detail": detail,
                             "seconds": round(time.monotonic() - t, 1)}
            print(f"  {'PASS' if ok else 'FAIL'} {name:14} {results[name]['seconds']:5}s  {detail}",
                  flush=True)
            if stop_early and not ok:
                break
        s.step("")
    return {
        "site": site, "started": started, "domains": domains,
        "passed": all(r["ok"] for r in results.values()),
        "checks": results, "hosts": hosts_table(s),
        "failed_requests": s.failures,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("site", choices=sorted(p.stem for p in (LAB / "sites").glob("*.py")))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--open", action="store_true", help="no whitelist")
    mode.add_argument("--domains", type=Path, help="file with one domain per line")
    mode.add_argument("--allow", help="comma-separated domains")
    ap.add_argument("--only", help="comma-separated check names")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--save", type=Path, help="write the result(s) as JSON")
    args = ap.parse_args()
    if args.repeat < 1:
        ap.error("--repeat must be at least 1")
    if args.domains and not args.domains.is_file():
        ap.error(f"no such file: {args.domains}")

    domains = None
    if args.domains:
        domains = read_domains(args.domains)
    elif args.allow:
        domains = [d for d in args.allow.split(",") if d]
    only = args.only.split(",") if args.only else None
    known = importlib.import_module(f"sites.{args.site}").CHECKS
    if only and (unknown := set(only) - set(known)):
        ap.error(f"unknown checks {sorted(unknown)}; choose from {list(known)}")

    runs = []
    for i in range(args.repeat):
        print(f"run {i + 1}/{args.repeat}", flush=True)
        runs.append(run(args.site, domains, only))
    refused = sorted({h for r in runs for h, row in r["hosts"].items()
                      if "blocked" in row["verdicts"]})
    # Anything else is a fault of the network or the lab, not of the list.
    errors = sorted({f"{h} {v}" for r in runs for h, row in r["hosts"].items()
                     for v in row["verdicts"] if v not in ("ok", "blocked")})
    print(f"passed {sum(r['passed'] for r in runs)}/{len(runs)}")
    print("hosts blocked:", ", ".join(refused) or "none")
    print("errors:", ", ".join(errors) or "none")
    if args.save:
        args.save.write_bytes(orjson.dumps(runs, option=orjson.OPT_INDENT_2))
    return 0 if all(r["passed"] for r in runs) else 1


if __name__ == "__main__":
    sys.exit(main())
