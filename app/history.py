"""What was changed, when, and from where, for the app's History page.

Nothing reports its own changes. server.py saves its state after each one, and
compare() finds what is different, so no way of changing something can be forgotten.
What AdGuard itself is set to is in the state too, as last seen.

The file has one entry in each line. A text can hold times, which the page writes in
the reader's own way: {t:SECONDS} for a moment, {m:MINUTES} for a time of the day.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

KEEP = 500  # entries
SPARE = 100  # more than that in the file before it is written again: appending spares the flash memory
MOST_NAMES = 10  # in one text
ADGUARD_LISTS = {"services": "Blocked services", "safe_search": "Safe search engines", "lists": "Filter lists", "rules": "Custom rules"}
ADGUARD_SWITCHES = {"protection": "Protection", "filtering": "Filtering", "adult": "Parental control", "malware": "Safe browsing"}
LAYER = {"services": "Services blocked for every device", "adult": "Adult sites", "malware": "Malware and scams", "safe_search": "Safe search"}
KINDS = {"allowed": "Allowed service", "blocked": "Blocked service"}

Change = tuple[str, str, str]  # what it is about, what changed, and a key by which server.py knows the cause


class History:
    """The entries, oldest first. Trouble with writing them must never stop what they are about."""

    def __init__(self, path: Path, opened: Callable[[Path, int], int]):
        self.path, self.opened = path, opened
        self.entries: list[dict] = []
        self.lines = 0  # in the file, or too many if it has to be written again
        text = ""
        try:
            text = path.read_text(errors="replace")
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"history: {exc!r}", file=sys.stderr, flush=True)
            self.lines = KEEP + SPARE
        if text:
            for line in text.splitlines():
                with contextlib.suppress(ValueError):  # the power went while it was written
                    self.entries.append(json.loads(line))
            self.lines = text.count("\n") if text.endswith("\n") else KEEP + SPARE
            del self.entries[:-KEEP]

    def add(self, changes: list[tuple[str, str, str]]) -> None:
        """Each: what it is about, what changed, and where that came from. The same
        change of several devices is one entry."""
        together: dict[tuple[str, str], list[str]] = {}
        for about, what, by in changes:
            together.setdefault((what, by), []).append(about)
        if not together:
            return
        new = [{"at": int(time.time()), "about": about, "what": what, "by": by} for (what, by), about in together.items()]
        self.entries = [*self.entries, *new][-KEEP:]
        try:
            if self.lines + len(new) > KEEP + SPARE:
                temporary = self.path.with_suffix(".new")
                self.write(temporary, os.O_TRUNC, self.entries)
                temporary.replace(self.path)
                self.lines = len(self.entries)
            else:
                self.write(self.path, os.O_APPEND, new)
                self.lines += len(new)
        except OSError as exc:
            self.lines = KEEP + SPARE
            print(f"history: {exc!r}", file=sys.stderr, flush=True)

    def write(self, path: Path, how: int, entries: list[dict]) -> None:
        with open(self.opened(path, how), "a", encoding="utf-8") as f:
            f.writelines(f"{json.dumps(e, ensure_ascii=False)}\n" for e in entries)
            f.flush()
            os.fsync(f.fileno())


def few(names: list[str]) -> str:
    more = len(names) - MOST_NAMES
    return ", ".join(names[:MOST_NAMES]) + (f" and {more} more" if more > 0 else "")


def differences(what: str, old: list[str], new: list[str], name: Callable[[str], str] = str) -> list[str]:
    parts = ("added", [name(i) for i in new if i not in set(old)]), ("removed", [name(i) for i in old if i not in set(new)])
    return [f"{what} {word}: {few(names)}" for word, names in parts if names]


def key_of(mac: str, track: str) -> str:
    """For a change of a device's profile or internet."""
    return mac if track == "profile" else f"{mac} {track}"


def switch(on: object) -> str:
    return "off" if on is False else "on"


def compare(old: dict, new: dict, names: Callable[[dict, str], dict[str, str]]) -> list[Change]:
    """What is different. `names` has those of the profiles and services in a state, by id."""
    found: list[Change] = []
    then, now = names(old, "profiles"), names(new, "profiles")

    def before(mode: str) -> str:
        return then.get(mode, mode)

    def after(mode: str) -> str:
        return now.get(mode, mode)

    def plan(schedule: list[dict], name: Callable[[str], str]) -> str:
        """A schedule in words."""
        if len(schedule) == 1:
            return f"{name(schedule[0]['mode'])} all day"
        ends = [*schedule[1:], *schedule[:1]]
        return ", ".join(f"{name(c['mode'])} {{m:{c['at']}}}–{{m:{end['at']}}}" for c, end in zip(schedule, ends, strict=True) if c["mode"]) or "nothing"

    def online(mode: str) -> str:
        return f"internet {mode}"

    def device(mac: str, was: dict, is_: dict) -> list[tuple[str, str]]:
        """Each change, and its key."""
        texts = [(f"Renamed from {was['name']}", mac)] if was["name"] != is_["name"] else []
        for track, old_plan, new_plan, old_name, new_name in (("profile", was, is_, before, after), ("internet", was["internet"], is_["internet"], online, online)):
            key, kind = key_of(mac, track), "" if track == "profile" else "internet "
            if any(old_plan[k] != new_plan[k] for k in ("mode", "until", "then")):
                mode, until = new_name(new_plan["mode"]), new_plan["until"]
                if old_plan["mode"] == new_plan["mode"]:
                    text = f"{'Stays on ' if until else 'Timer removed, stays on '}{mode}".replace("on internet", "with internet")
                else:
                    text = mode.capitalize() if kind else f"{old_name(old_plan['mode'])} → {mode}"
                texts.append((text + (f" until {{t:{until}}}, then {new_name(new_plan['then'])}" if until else ""), key))
            if old_plan["schedule"] != new_plan["schedule"]:
                texts.append((f"Own {kind}schedule: {plan(old_plan['schedule'], old_name)} → {plan(new_plan['schedule'], new_name)}", key))
            if old_plan["follows"] != new_plan["follows"]:
                texts.append((f"Its {kind}schedule is {switch(new_plan['follows'])}", key))
        return texts

    were, are = ({d["mac"]: d for d in (*state["devices"], state["others"])} for state in (old, new))
    for mac in dict.fromkeys([*were, *are]):
        if mac not in are:
            found.append((were[mac]["name"], "Device removed", mac))
        elif mac not in were:
            found.append((are[mac]["name"], f"Device added, on {after(are[mac]['mode'])}", mac))
        else:
            found += [(are[mac]["name"], text, key) for text, key in device(mac, were[mac], are[mac])]
    if old["schedule"] != new["schedule"]:
        found.append(("House schedule", f"{plan(old['schedule'], before)} → {plan(new['schedule'], after)}", ""))
    if old["internet_schedule"] != new["internet_schedule"]:
        found.append(("House internet schedule", f"{plan(old['internet_schedule'], online)} → {plan(new['internet_schedule'], online)}", ""))
    if old["schedules_on"] != new["schedules_on"]:
        found.append(("Schedules", f"Switched {switch(new['schedules_on'])}", ""))
    return [*found, *library(old, new, names), *access(old, new), *adguard(old["seen"], new["seen"], names(new, "adguard"))]


def library(old: dict, new: dict, names: Callable[[dict, str], dict[str, str]]) -> list[Change]:
    """A person's own profiles and services."""
    found = []

    def service(was: dict, is_: dict) -> list[str]:
        return differences("domains", was["domains"], is_["domains"])

    def profile(was: dict, is_: dict) -> list[str]:
        def called(kind: str) -> Callable[[str], str]:
            known = names(old, kind) | names(new, kind)
            return lambda i: known.get(i, i)

        texts = []
        if (was["only"] is None) != (is_["only"] is None):
            texts.append("everything else is open" if is_["only"] is None else "everything else is blocked")
        if is_["only"] is not None:
            texts += differences("allowed services", was["only"] or [], is_["only"], called("allowed"))
        for key, kind in (("blocks", "blocked"), ("block_services", "adguard")):
            texts += differences("blocked services", was[key], is_[key], called(kind))
        if was["layer"]["lists"] != is_["layer"]["lists"]:
            texts.append(f"AdGuard's layer {switch(is_['layer']['lists'])}")
        else:
            texts += [f"{label} {switch(is_['layer'][part])}" for part, label in LAYER.items()
                      if switch(was["layer"][part]) != switch(is_["layer"][part])]
        if any(was[k] != is_[k] for k in ("says", "color", "picture")):
            texts.append("description or look")
        return texts

    for kind, word, texts in (*((k, w, service) for k, w in KINDS.items()), ("profiles", "Profile", profile)):
        were, are = ({i["id"]: i for i in state["own"][kind]} for state in (old, new))
        for key in dict.fromkeys([*were, *are]):
            if key not in are:
                found.append((were[key]["name"], f"{word} deleted", ""))
            elif key not in were:
                found.append((are[key]["name"], f"{word} added" + (f": {few(are[key]['domains'])}" if word != "Profile" else ""), ""))
            elif text := "; ".join([*([f"renamed from {were[key]['name']}"] if were[key]["name"] != are[key]["name"] else []), *texts(were[key], are[key])]):
                found.append((are[key]["name"], f"{word}: {text}", ""))
    return found


def access(old: dict, new: dict) -> list[Change]:
    if old["network"] and old["network"] != new["network"]:
        return [("The network", f"{old['network']} → {new['network']}", ""), *access(old | {"network": None}, new)]
    if old["password"] != new["password"]:  # which ends all sessions, and starts one
        return [("PIN", "Changed" if new["password"] else "Set back to the first one", "")]
    others = [(text, "Changed", "") for of, text in (("adguard", "AdGuard's password"), ("router", "The router's password")) if old["changed"][of] != new["changed"][of]]
    there, gone = new["sessions"].keys() - old["sessions"].keys(), old["sessions"].keys() - new["sessions"].keys()
    ended = [key for key in gone if old["sessions"][key] > time.time()]
    return [*others, *[("This app", "Logged in", "")] * len(there), *[("This app", "Logged out", "")] * len(ended)]


def adguard(old: dict, new: dict, services: dict[str, str]) -> list[Change]:
    """AdGuard's own settings, and the version of this app. What was not seen before is no change."""
    found = [("AdGuard", f"{label} {switch(new[k])}", k) for k, label in ADGUARD_SWITCHES.items() if k in old and old[k] != new[k]]
    found += [("AdGuard", text, k) for k, label in ADGUARD_LISTS.items() if k in old
              for text in differences(label, old[k], new[k], lambda i: services.get(i, i))]
    if old.get("version") and new.get("version") and old["version"] != new["version"]:
        found.append(("This app", f"Version {old['version']} → {new['version']}", "version"))
    return found
