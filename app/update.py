#!/usr/bin/env python3
"""Update the app from its git repository, or go back to an earlier version.

Runs as root, apart from the app. The app has no rights to change itself: it
leaves a request, and modes-update.service starts this program for it. The same
service runs every night, to look for new versions and, if that is switched on,
install the newest. What is found and done is in the status file, for the app.

    update.py run       carry out the app's request, or else the nightly check
    update.py record    note the version that install.sh has just started

A version is a commit on the branch that the clone follows. Its number is its
place in the branch's history.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
STATUS = Path("/var/lib/modes-update/status.json")
REQUEST = Path("/run/modes/request")
THIS = "app/update.py"
EARLIER = 10


class UpdateError(Exception):
    """A reason to show to the person."""


def git(*args: str, given: str | None = None) -> str:
    try:
        done = subprocess.run(["git", "-C", str(REPO), *args], input=given, capture_output=True, text=True,
                              timeout=300, check=False, env=os.environ | {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"git {args[0]}: {exc}") from exc
    if done.returncode:
        raise UpdateError(f"git {args[0]}: {done.stderr.strip()[-300:]}")
    return done.stdout.strip()


def commits(*selection: str) -> list[dict]:
    """Newest first. A merged branch counts as one version."""
    lines = git("log", "--first-parent", "--format=%H%x09%ct%x09%s", *selection).splitlines()
    return [{"hash": h, "at": int(at), "says": says} for h, at, says in (line.split("\t", 2) for line in lines)]


def numbered(found: list[dict]) -> list[dict]:
    """Add the numbers to consecutive versions."""
    first = int(git("rev-list", "--count", "--first-parent", found[0]["hash"])) if found else 0
    return [{**c, "number": first - i} for i, c in enumerate(found)]


def can_update(hashes: list[str]) -> set[str]:
    """Those that have this program: from an older one there would be no way on."""
    found = git("cat-file", "--batch-check", given="".join(f"{h}:{THIS}\n" for h in hashes)).splitlines()
    return {h for h, line in zip(hashes, found, strict=True) if not line.endswith("missing")}


class Updater:
    def __init__(self) -> None:
        self.status = {"auto": False, "installed": None, "newer": [], "earlier": [], "checked": None,
                       "doing": None, "result": None, "failed": None, "web": None, "problem": None}
        self.load()

    def load(self) -> None:
        if STATUS.exists():
            self.status |= json.loads(STATUS.read_text())

    def save(self) -> None:
        STATUS.parent.mkdir(mode=0o755, exist_ok=True)
        temporary = STATUS.with_suffix(".new")
        temporary.write_text(json.dumps(self.status, indent=1))
        temporary.chmod(0o644)
        temporary.replace(STATUS)

    def look(self) -> None:
        """Compare the running version with the branch as last fetched."""
        now = self.status["installed"]["hash"]
        self.status.update(newer=[], earlier=[], problem=None)
        try:
            newest = git("rev-parse", "@{upstream}")
            if git("rev-list", "--count", f"{newest}..{now}") != "0":
                raise UpdateError("This server has commits of its own, so update it by hand with git.")
            self.status["newer"] = numbered(commits(f"{now}..{newest}"))
            earlier = numbered(commits("--max-count", str(EARLIER + 1), now))[1:]
            able = can_update([c["hash"] for c in earlier]) if earlier else set()
            self.status["earlier"] = [c for c in earlier if c["hash"] in able]
            web = re.fullmatch(r"(?:https://|git@)(github\.com)[/:]([\w.-]+/[\w.-]+?)(?:\.git)?",
                               git("remote", "get-url", "origin"))
            self.status["web"] = web and f"https://{web[1]}/{web[2]}"
        except UpdateError as exc:
            self.status["problem"] = str(exc)

    def record(self) -> None:
        self.status["installed"] = numbered(commits("--max-count", "1", "HEAD"))[0]
        self.look()
        self.save()

    def check(self) -> None:
        git("fetch", "--quiet")
        self.status["checked"] = int(time.time())
        self.look()

    def install(self, commit: str) -> tuple[bool, str]:
        """Put a version in place and start it. Local edits are kept, or git refuses."""
        git("reset", "--quiet", "--keep", commit)
        done = subprocess.run([str(REPO / "app/install.sh")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, check=False)
        self.load()  # install.sh has recorded the version
        return done.returncode == 0, done.stdout.strip()[-800:]

    def go(self, target: dict) -> None:
        before = self.status["installed"]
        back = target["number"] < before["number"]
        self.status["doing"] = {"number": target["number"], "since": int(time.time())}
        self.save()
        try:
            ok, log = self.install(target["hash"])
        except UpdateError as exc:
            changed = git("diff", "--name-only", "HEAD").split()
            raise UpdateError(f"These files were changed on the server: {', '.join(changed)}. Undo that, or keep the "
                              "change in a fork." if changed else str(exc)) from exc
        if ok:
            self.status["failed"] = None
            text = f"{'Went back' if back else 'Updated'} to version {target['number']}."
            if back and self.status["auto"]:
                self.status["auto"] = False
                text += " Automatic updates are now off, so that it stays there."
            self.result(True, text)
            return
        again, _ = self.install(before["hash"])
        self.status["failed"] = target["hash"]
        self.result(False, f"Version {target['number']} did not start. " + (
            f"The app is back on version {before['number']}." if again
            else f"Version {before['number']} did not start again either."), log)

    def result(self, ok: bool, text: str, log: str = "") -> None:
        self.status["result"] = {"ok": ok, "text": text, "log": log, "at": int(time.time())}

    def carry_out(self, request: dict | None) -> None:
        match request:
            case None:
                self.check()
                newer = self.status["newer"]
                if self.status["auto"] and newer and newer[0]["hash"] != self.status["failed"]:
                    self.go(newer[0])
            case {"do": "check"}:
                self.check()
                self.status["result"] = None
            case {"do": "auto", "on": bool(on)}:
                self.status["auto"] = on
            case {"do": "to", "hash": str(wanted)}:
                target = next((c for c in self.status["newer"] + self.status["earlier"] if c["hash"] == wanted), None)
                if not target:
                    raise UpdateError("That version is not in the list any more.")
                self.go(target)
            case _:
                raise UpdateError("The app asked for something unknown.")

    def run(self) -> None:
        request = take_request()
        try:
            self.carry_out(request)
        except UpdateError as exc:
            self.result(False, str(exc))
        self.status["doing"] = None
        self.look()
        self.save()


def take_request() -> dict | None:
    """The app's request, removed. The app may write anything here: follow no link,
    read little, and let carry_out() accept only what it knows."""
    try:
        handle = os.open(REQUEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        REQUEST.unlink()
        return {}
    with open(handle, "rb") as f:
        data = f.read(1000)
    REQUEST.unlink()
    try:
        request = json.loads(data)
    except ValueError:
        return {}
    return request if isinstance(request, dict) else {}


def main() -> int:
    if sys.argv[1:] not in (["run"], ["record"]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        getattr(Updater(), sys.argv[1])()
    except UpdateError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
