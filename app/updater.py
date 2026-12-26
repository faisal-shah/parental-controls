#!/usr/bin/env python3
"""Update the app from its git repository, or go back to an earlier version.

Runs as root, apart from the app. The app has no rights to change itself: it
leaves a request, and modes-update.service starts this program for it. The same
service runs every night, to look for new versions and, if that is switched on,
install the newest. What is found and done is in the status file, for the app.

    updater.py run       carry out the app's request, or else the nightly check
    updater.py record    note the version that install.sh has just started
    updater.py by_hand   for install.sh in the clone: install what is in it

A version is a commit on the branch that the clone follows. Its number is its
place in the branch's history.

Every version is unpacked into a folder of its own and started from there. The
one that ran before stays as it was, so undoing an update needs no git. A note
on disk says that an update is under way. If this program is stopped halfway, by
a power cut for example, systemd starts it again for the note and it undoes the
update.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # a version's own folder, or the clone for `by_hand`
HOME = Path("/var/lib/modes-update")
STATUS = HOME / "status.json"
UNFINISHED = HOME / "unfinished"  # modes-update.path watches it
VERSIONS = HOME / "versions"
STATE = Path("/var/lib/modes/modes.json")
STATE_BEFORE = HOME / "modes.json"
REQUEST = Path("/run/modes/request")
ORIGIN = ".origin"  # in a version's folder: the clone and the commit it came from
THIS = "app/updater.py"
LOCK = Path("/run/lock/modes-update")
EARLIER = 10


class UpdateError(Exception):
    """A reason to show to the person."""


def write(path: Path, text: str, mode: int = 0o644, owner: os.stat_result | None = None) -> None:
    """The old text or the new, also after a power cut."""
    HOME.mkdir(mode=0o755, exist_ok=True)
    temporary = HOME / "writing"  # never in the app's own folder, where the app could put a link
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
        f.flush()
        if owner:
            os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
        os.fsync(f.fileno())
    temporary.replace(path)
    folder = os.open(path.parent, os.O_RDONLY)
    os.fsync(folder)
    os.close(folder)


def read_state() -> str | None:
    """The app's own file, so not to be followed if it is a link."""
    try:
        with open(os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW)) as f:
            return f.read()
    except FileNotFoundError:
        return None


def call(*command: str, given: str | None = None) -> str:
    try:
        done = subprocess.run(command, input=given, capture_output=True, text=True, timeout=300, check=False,
                              env=os.environ | {"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"{command[0]}: {exc}") from exc
    if done.returncode:
        raise UpdateError(f"{command[0]}: {done.stderr.strip()[-300:]}")
    return done.stdout.strip()


class Clone:
    """The git clone the app was installed from. Only ever fetched into."""

    def __init__(self, path: str):
        self.path = path

    def git(self, *args: str, given: str | None = None) -> str:
        return call("git", "-c", f"safe.directory={self.path}", "-C", self.path, *args, given=given)

    def commits(self, *selection: str) -> list[dict]:
        """Newest first. A merged branch counts as one version."""
        lines = self.git("log", "--first-parent", "--format=%H%x09%ct%x09%s", *selection).splitlines()
        found = [line.split("\t", 2) for line in lines]
        first = int(self.git("rev-list", "--count", "--first-parent", found[0][0])) if found else 0
        return [{"hash": h, "at": int(at), "says": says, "number": first - i} for i, (h, at, says) in enumerate(found)]

    def fetch(self) -> None:
        for lock in Path(self.path, ".git").rglob("*.lock"):
            if lock.stat().st_mtime < time.time() - 600:  # left by a power cut
                lock.unlink()
        self.git("fetch", "--quiet", "--prune")

    def newest(self) -> str:
        try:
            return self.git("rev-parse", "--verify", "@{upstream}^{commit}")
        except UpdateError as exc:
            raise UpdateError("The branch this server follows is gone, so there are no updates. "
                              f"The app keeps working. ({exc})") from exc

    def own_changes(self, back: bool) -> None:
        """What was changed on this server would be missing from another version."""
        if changed := self.git("diff", "--name-only", "HEAD").split():
            raise UpdateError(f"These files were changed on the server: {', '.join(changed)}. Undo that, or keep the "
                              "change in a fork.")
        if not back and self.git("rev-list", "--count", f"{self.newest()}..HEAD") != "0":
            raise UpdateError("This server has commits that the branch does not have, so update it by hand with git.")

    def can_update(self, hashes: list[str]) -> set[str]:
        """Those that have this program: from an older one there would be no way on."""
        found = self.git("cat-file", "--batch-check", given="".join(f"{h}:{THIS}\n" for h in hashes)).splitlines()
        return {h for h, line in zip(hashes, found, strict=True) if not line.endswith("missing")}

    def unpack(self, tree: str, commit: str) -> Path:
        """`tree` is the commit itself, or one with the changes made on this server."""
        folder = VERSIONS / tree
        if not folder.exists():
            partial, archive = VERSIONS / "partial", VERSIONS / "partial.tar"
            shutil.rmtree(partial, ignore_errors=True)
            partial.mkdir(mode=0o755, parents=True)
            self.git("archive", "--format=tar", f"--output={archive}", tree)
            call("tar", "-xf", str(archive), "-C", str(partial))
            archive.unlink()
            (partial / ORIGIN).write_text(json.dumps({"clone": self.path, "commit": commit}))
            os.sync()
            partial.rename(folder)
        return folder


class Updater:
    def __init__(self) -> None:
        self.status = {"auto": False, "installed": None, "newer": [], "earlier": [], "checked": None, "doing": None,
                       "result": None, "failed": None, "web": None, "problem": None, "clone": None, "folder": None,
                       "by_hand": None}  # what was in the clone when it was last installed from there
        self.said = ""  # by install.sh
        self.touched = True  # did install.sh get as far as changing anything?
        self.load()

    @property
    def clone(self) -> Clone:
        if not self.status["clone"] or not Path(self.status["clone"], ".git").exists():
            raise UpdateError(f"The clone this app was installed from, {self.status['clone']}, is gone. "
                              "Clone it again and run its app/install.sh.")
        return Clone(self.status["clone"])

    def load(self) -> None:
        try:
            self.status |= json.loads(STATUS.read_text())
        except FileNotFoundError:
            pass
        except (ValueError, TypeError) as exc:
            print(f"starting with a new status file: {exc}", file=sys.stderr)

    def save(self) -> None:
        write(STATUS, json.dumps(self.status, indent=1))

    def look(self) -> None:
        """Compare the running version with the branch as last fetched."""
        self.status.update(newer=[], earlier=[], problem=None)
        try:
            clone, now = self.clone, self.status["installed"]["hash"]
            web = re.fullmatch(r"(?:https://|git@)(github\.com)[/:]([\w.-]+/[\w.-]+?)(?:\.git)?",
                               clone.git("remote", "get-url", "origin"))
            self.status["web"] = web and f"https://{web[1]}/{web[2]}"
            earlier = clone.commits("--max-count", str(EARLIER + 1), now)[1:]
            able = clone.can_update([c["hash"] for c in earlier]) if earlier else set()
            self.status["earlier"] = [c for c in earlier if c["hash"] in able]
            self.status["newer"] = clone.commits(f"{now}..{clone.newest()}")
        except UpdateError as exc:
            self.status["problem"] = str(exc)

    def record(self) -> None:
        origin = json.loads((HERE / ORIGIN).read_text())
        self.status["clone"] = origin["clone"]
        self.status["installed"] = self.clone.commits("--max-count", "1", origin["commit"])[0]
        self.status["folder"] = str(HERE)
        self.look()
        self.save()

    def by_hand(self) -> None:
        """Install what is in the clone, with any changes made there, and undo it like
        any other update if it does not run. The clone does not follow what is done on
        the page. So if nothing is new in it since the last time, or it is behind, the
        version that runs is installed again, with the settings as they are now."""
        clone, installed, folder = Clone(str(HERE)), self.status["installed"], self.status["folder"]
        if new := clone.git("ls-files", "--others", "--exclude-standard", "--", "app", "sites"):
            raise UpdateError(f"Git does not know these new files, so they would be missing: {', '.join(new.splitlines())}. "
                              f"Run this first: git -C {HERE} add app sites")
        if UNFINISHED.exists():
            self.undo_unfinished()
        head = clone.git("rev-parse", "HEAD")
        tree = clone.git("-c", "user.name=modes", "-c", "user.email=modes@localhost", "stash", "create") or head
        content = clone.git("rev-parse", f"{tree}^{{tree}}")
        behind = False
        if installed and tree == head != installed["hash"]:
            with contextlib.suppress(UpdateError):  # not in this clone
                clone.git("merge-base", "--is-ancestor", head, installed["hash"])
                behind = True
        if installed and folder and Path(folder).exists() and (behind or content == self.status["by_hand"]):
            target = installed
            print(f"Nothing is new in {HERE} since the last time, so version {installed['number']}, which runs now, stays.")
        else:
            target, folder = clone.commits("--max-count", "1", head)[0], str(clone.unpack(tree, head))
        print(f"Installing version {target['number']}. This takes about a minute.", flush=True)
        if Path(self.status["folder"] or "none").exists():
            self.start(target, folder)
        else:
            self.result(self.install(folder)[0], f"Version {target['number']}: first installation.")
        ok = self.status["result"]["ok"]
        print("\n".join(filter(None, [self.said] if ok else [self.status["result"]["log"] or self.said, self.status["result"]["text"]])))
        self.status["doing"] = None
        if ok:
            self.status["by_hand"] = content
        self.look()
        self.save()
        if not ok:
            raise UpdateError("That did not work. If you changed /etc/modes.env, correct it and run this again.")

    def check(self) -> None:
        self.clone.fetch()
        self.status["checked"] = int(time.time())
        self.look()

    def install(self, folder: str) -> tuple[bool, str]:
        try:
            done = subprocess.run([f"{folder}/app/install.sh"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, check=False)
        except OSError as exc:
            return False, str(exc)
        self.said = done.stdout.strip()[-800:]
        self.touched = done.returncode != 3
        self.load()  # install.sh has recorded the version
        return done.returncode == 0 and self.status["folder"] == folder, self.said

    def go(self, target: dict) -> None:
        back = target in self.status["earlier"]
        self.clone.own_changes(back)
        self.start(target, str(self.clone.unpack(target["hash"], target["hash"])), back)

    def start(self, target: dict, folder: str, back: bool = False) -> None:
        self.status["doing"] = {"number": target["number"], "since": int(time.time())}
        self.save()
        STATE_BEFORE.unlink(missing_ok=True)
        if (state := read_state()) is not None:
            write(STATE_BEFORE, state, 0o600)
        note = {"folder": self.status["folder"], "before": self.status["installed"], "target": target}
        write(UNFINISHED, json.dumps(note))
        ok, log = self.install(folder)
        if not ok and not self.touched:
            UNFINISHED.unlink()
            self.status["failed"] = target["hash"]
            self.result(False, f"Version {target['number']} was not installed. The app goes on as before.", log)
            self.tidy()
            return
        if not ok:
            self.undo(note, f"Version {target['number']} did not start.", log)
            return
        UNFINISHED.unlink(missing_ok=True)
        self.status["failed"] = None
        again = target["hash"] == note["before"]["hash"]
        text = f"{'Went back' if back else 'Installed again:' if again else 'Updated'} {'' if again else 'to '}version {target['number']}."
        if back and self.status["auto"]:
            self.status["auto"] = False
            text += " Automatic updates are now off, so that it stays there."
        self.result(True, text)
        self.tidy()

    def undo(self, note: dict, why: str, log: str = "") -> None:
        """Start the version from before the update, with the devices and schedules
        as they were: the new one may have changed them in its own way."""
        call("systemctl", "stop", "modes")
        try:
            if STATE_BEFORE.exists() and STATE.exists():
                write(STATE, STATE_BEFORE.read_text(), 0o600, STATE.lstat())
        except OSError as exc:  # a full disk; what matters most is that the app runs
            print(f"the devices are as the new version left them: {exc}", file=sys.stderr)
        again, said = self.install(note["folder"])
        UNFINISHED.unlink(missing_ok=True)
        self.status["failed"] = note["target"]["hash"]
        number = note["before"]["number"]
        self.result(False, f"{why} " + (f"The app is back on version {number}." if again
                                        else f"Version {number} did not start again either."), log or said)
        if again:
            self.tidy()

    def undo_unfinished(self) -> None:
        note = json.loads(UNFINISHED.read_text())
        self.undo(note, f"The update to version {note['target']['number']} was interrupted.")

    def tidy(self) -> None:
        for folder in VERSIONS.iterdir():
            if str(folder) != self.status["folder"]:
                shutil.rmtree(folder, ignore_errors=True)

    def result(self, ok: bool, text: str, log: str = "") -> None:
        self.status["result"] = {"ok": ok, "text": text, "log": log, "at": int(time.time())}

    def carry_out(self, request: dict | None) -> None:
        match request:
            case None:
                self.check()
                newer = self.status["newer"]
                if self.status["auto"] and newer and newer[0]["hash"] != self.status["failed"]:
                    self.go(newer[0])
                elif self.status["result"] and self.status["result"].get("check"):
                    self.status["result"] = None  # the trouble of an earlier night is over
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
        if not self.status["installed"]:  # the status file was lost or damaged
            self.record()
        if UNFINISHED.exists():
            try:
                self.undo_unfinished()
            except Exception:
                time.sleep(60)  # systemd starts this again at once, for the note
                raise
        else:
            request = take_request()
            try:
                self.carry_out(request)
            except (UpdateError, OSError) as exc:
                self.result(False, str(exc))
                self.status["result"]["check"] = request is None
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
        clear_request()
        return {}
    try:
        data = os.read(handle, 1000)
    except OSError:  # a folder
        data = b""
    os.close(handle)
    clear_request()
    try:
        request = json.loads(data)
    except ValueError:
        return {}
    return request if isinstance(request, dict) else {}


def clear_request() -> None:
    if REQUEST.is_dir() and not REQUEST.is_symlink():
        shutil.rmtree(REQUEST)
    else:
        REQUEST.unlink()


def main() -> int:
    if sys.argv[1:] not in (["run"], ["record"], ["by_hand"]):
        print(__doc__, file=sys.stderr)
        return 2
    if sys.argv[1] != "record":  # that one is started by the others, by way of install.sh
        lock = open(LOCK, "w")  # noqa: SIM115  held until the end
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Waiting for an update that is under way.", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
            if sys.argv[1] == "run" and not UNFINISHED.exists() and not REQUEST.exists():
                return 0  # started for an installation by hand, which has ended well
    try:
        getattr(Updater(), sys.argv[1])()
    except UpdateError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
