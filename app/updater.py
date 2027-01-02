#!/usr/bin/env python3
"""Install, update and go back: the app's versions on the router.

Runs as root, apart from the app. The app has no rights to change itself: it
leaves a request, and adguard-profiles-update.init starts this program for it. It never looks
for a version, or installs one, unless a person asked for that on the app's page.
What is found and done is in the status file, for the app.

    updater.py run      carry out the app's request, or undo an update that was cut short
    updater.py newest   for install.sh: install the newest version, or start it again
    updater.py ready    does this program work here? Asked of a new version

A version is a release on GitHub with a tag such as app-35. It is known by its commit,
and its time decides what is newer. Each is unpacked into a folder of its own, and
`current` is a link to the one that runs. The ones that ran before stay as they were, so
going back needs no internet.

A note on disk says that an update is under way. If this program is stopped
halfway, by a power cut for example, it is started again for the note and undoes
the update.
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
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime
from pathlib import Path

HOME = Path("/opt/adguard-profiles")
STATUS = HOME / "status.json"
UNFINISHED = HOME / "unfinished"
VERSIONS = HOME / "versions"
PARTIAL = VERSIONS / "partial"  # one that is being unpacked
CURRENT = HOME / "current"
STATE = HOME / "state/state.json"
STATE_BEFORE = HOME / "state.json"
REQUEST = Path("/var/run/adguard-profiles/request")
LOCK = Path("/var/lock/adguard-profiles-update")
REPOSITORY = "faisal-shah/parental-controls"
TAG = "app-"  # and the version's number
ABOUT = "version.json"  # in a version's folder: its hash, number, time and what is new
PARTS = ("app", "sites", "profiles.json")  # what the app needs of the repository
SERVICES = ("adguard-profiles", "adguard-profiles-router", "adguard-profiles-update")
KEEP = 5  # versions, with the one that runs


class UpdateError(Exception):
    """A reason to show to the person."""


def write(path: Path, text: str, mode: int = 0o644, owner: os.stat_result | None = None) -> None:
    """The old text or the new, also after a power cut."""
    temporary = HOME / "writing"  # never in the app's own folder, where the app could put a link
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
        f.flush()
        if owner:
            os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
        os.fsync(f.fileno())
    temporary.replace(path)


def read_state() -> str | None:
    """The app's own file, so not to be followed if it is a link."""
    try:
        with open(os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW)) as f:
            return f.read()
    except FileNotFoundError:
        return None


class Router:
    """What this program does to the router outside of HOME."""

    def run(self, *command: str, given: dict | None = None) -> str:
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False, env=os.environ | (given or {}))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(f"{command[0]}: {exc}") from exc
        if done.returncode:
            raise UpdateError((done.stderr or done.stdout).strip()[-600:] or f"{' '.join(command)}: failed")
        return done.stdout.strip()

    def setting(self, name: str, default: str) -> str:
        try:
            return self.run("uci", "-q", "get", f"adguard-profiles.main.{name}")
        except UpdateError:  # not set
            return default

    def fetch(self, url: str, to: Path) -> None:
        try:
            self.run("uclient-fetch", "-q", "-T", "30", "-O", str(to), url)
        except UpdateError as exc:
            raise UpdateError(f"GitHub did not give {url}. Is the internet working? {exc}") from exc

    def accepts(self, folder: Path) -> None:
        """Look at the settings and profiles as the new version would. Raises with its reason."""
        self.run("/bin/sh", "/etc/rc.common", str(folder / "app/adguard-profiles.init"), "check", given={"APP_VERSION": str(folder)})

    def place(self, folder: Path) -> None:
        """Put the version's services where OpenWrt starts them."""
        for name in SERVICES:
            if not (source := folder / f"app/{name}.init").exists():  # a version from before this service
                continue
            service, text = Path("/etc/init.d", name), source.read_text()
            if not service.exists() or service.read_text() != text:
                write(service, text, 0o755)
            self.run(str(service), "enable")

    def restart(self) -> None:
        self.earlier = len(self.log_lines())
        self.run("/etc/init.d/adguard-profiles", "restart")

    def stop(self) -> None:
        if (service := Path("/etc/init.d/adguard-profiles")).exists():
            self.run(str(service), "stop")

    def process(self) -> int | None:
        """The app's process, or None while it does not run."""
        found = json.loads(self.run("ubus", "call", "service", "list", '{"name": "adguard-profiles"}')).get("adguard-profiles", {})
        return next((i.get("pid") for i in found.get("instances", {}).values() if i["running"]), None)

    def answers(self) -> bool:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{self.setting('port', '8080')}/api/device", timeout=2).close()
        except OSError:
            return False
        return True

    def log_lines(self) -> list[str]:
        return [line.partition("]: ")[2] for line in self.run("logread", "-e", r"python3\[").splitlines()]

    def log(self) -> str:
        """What the app has said since its last restart."""
        return "\n".join(self.log_lines()[self.earlier:][-12:])

    def wait(self, seconds: float) -> None:
        time.sleep(seconds)


class Updater:
    def __init__(self, router: Router) -> None:
        self.router = router
        self.api = f"https://api.github.com/repos/{router.setting('repository', REPOSITORY)}"
        self.previews = router.setting("previews", "0") == "1"  # releases that GitHub marks as such, to try them
        self.status = {"installed": None, "newer": [], "earlier": [], "checked": None, "doing": None,
                       "result": None,
                       "web": f"https://github.com/{router.setting('repository', REPOSITORY)}"}
        try:
            self.status |= {k: v for k, v in json.loads(STATUS.read_text()).items() if k in self.status and k != "web"}
        except FileNotFoundError:
            pass
        except (ValueError, AttributeError) as exc:
            print(f"starting with a new status file: {exc}", file=sys.stderr)

    def save(self) -> None:
        try:
            write(STATUS, json.dumps(self.status, indent=1))
        except OSError as exc:  # full storage; an update may be what frees it, and the app says so itself
            print(f"the state of the updates is not saved: {exc}", file=sys.stderr)

    # What there is

    def ask(self, what: str) -> list:
        with tempfile.NamedTemporaryFile() as answer:
            self.router.fetch(f"{self.api}/{what}", Path(answer.name))
            return json.loads(Path(answer.name).read_text())

    def releases(self) -> list[dict]:
        """The app's versions, newest first. The repository has releases of other things too."""
        try:
            commits = {r["ref"].rpartition("/")[2]: r["object"]["sha"] for r in self.ask(f"git/matching-refs/tags/{TAG}") if r["object"]["type"] == "commit"}
            found = [{"hash": commits[tag], "number": int(tag.removeprefix(TAG)), "says": r["name"] or tag,
                      "at": int(datetime.fromisoformat(r["published_at"]).timestamp())}
                     for r in self.ask("releases?per_page=100")
                     if re.fullmatch(TAG + "[0-9]+", tag := r["tag_name"]) and tag in commits and (self.previews or not r["prerelease"])]
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise UpdateError(f"GitHub's list of versions is not as expected: {exc!r}") from exc
        if not found:
            raise UpdateError(f"{self.status['web']}/releases has no version of the app.")
        return sorted(found, key=lambda r: r["at"], reverse=True)

    def check(self) -> list[dict]:
        found = self.releases()
        self.status["checked"] = int(time.time())
        self.status["newer"] = found
        self.look()
        return found

    def look(self) -> None:
        """Note what is on disk: the version that runs, and those to go back to."""
        now = CURRENT.resolve() if CURRENT.exists() else None
        here = {folder: json.loads((folder / ABOUT).read_text()) for folder in VERSIONS.iterdir() if (folder / ABOUT).exists()}
        self.status["installed"] = here.pop(now, None)
        runs = self.status["installed"] or {"hash": None, "at": 0}
        self.status["earlier"] = sorted((v for v in here.values() if v["at"] < runs["at"]), key=lambda v: v["at"], reverse=True)
        self.status["newer"] = [v for v in self.status["newer"] if v["at"] > runs["at"]]

    def unpack(self, version: dict) -> Path:
        folder = VERSIONS / version["hash"]
        if not folder.exists():
            PARTIAL.mkdir()
            with tempfile.TemporaryDirectory() as place:
                archive = Path(place, "version.tar.gz")
                self.router.fetch(f"{self.api}/tarball/{version['hash']}", archive)
                try:
                    with tarfile.open(archive) as tar:
                        for member in tar:
                            member.name = member.name.partition("/")[2]  # without GitHub's own folder
                            if member.name.partition("/")[0] in PARTS:
                                tar.extract(member, PARTIAL, filter="data")
                except (tarfile.TarError, EOFError, zlib.error) as exc:
                    raise UpdateError(f"What GitHub sent is damaged: {exc}") from exc
            (PARTIAL / ABOUT).write_text(json.dumps(version))
            os.sync()
            PARTIAL.rename(folder)
        return folder

    # Changing the version

    def start(self, target: dict) -> None:
        now = self.status["installed"]
        back = bool(now) and target["at"] < now["at"]
        self.status["doing"] = {"number": target["number"], "since": int(time.time())}
        self.save()
        folder = self.unpack(target)
        try:
            self.router.accepts(folder)
        except UpdateError as exc:
            self.result(False, f"Version {target['number']} was not installed. {'The app goes on as before.' if now else ''}", str(exc))
            self.tidy(without=folder)
            return
        STATE_BEFORE.unlink(missing_ok=True)
        if (state := read_state()) is not None:
            write(STATE_BEFORE, state, 0o600)
        note = {"before": now, "target": target}
        write(UNFINISHED, json.dumps(note))
        if log := self.switch(folder):
            self.undo(note, f"Version {target['number']} did not start.", log)
            return
        UNFINISHED.unlink()
        again = now and target["hash"] == now["hash"]
        self.result(True, f"{'Started again:' if again else 'Went back to' if back else 'Updated to' if now else 'Installed'} version {target['number']}.")
        os.utime(folder)
        self.tidy()

    def switch(self, folder: Path) -> str:
        """Run this version. Returns nothing, or the log of one that does not run."""
        try:
            self.router.stop()  # with its own service, which knows what that version leaves in the firewall
            self.router.place(folder)
            link = HOME / "next"
            link.unlink(missing_ok=True)
            link.symlink_to(folder)
            link.replace(CURRENT)
            self.router.restart()
            for _ in range(20):
                self.router.wait(1)
                if self.router.answers():
                    break
            else:
                return f"It does not answer.\n{self.router.log()}"
            # Longer than the app takes to repeat its regular work with AdGuard.
            process = self.router.process()
            for _ in range(40):
                self.router.wait(1)
                if not process or self.router.process() != process:
                    return f"It does not keep running.\n{self.router.log()}"
            self.router.run("python3", "-B", str(folder / "app/updater.py"), "ready")
        except Exception as exc:  # whatever it is, the version before must run again
            return repr(exc) if not isinstance(exc, UpdateError) else str(exc)
        return ""

    def undo(self, note: dict, why: str, log: str = "") -> None:
        """Start the version from before the update, with the devices and schedules
        as they were: the new one may have changed them in its own way."""
        before = note["before"]
        with contextlib.suppress(UpdateError):  # switch() tries it again, and says why not
            self.router.stop()
        if before:
            try:
                if STATE_BEFORE.exists():
                    write(STATE, STATE_BEFORE.read_text(), 0o600, STATE.parent.lstat())
            except OSError as exc:  # full storage; what matters most is that the app runs
                print(f"the devices are as the new version left them: {exc}", file=sys.stderr)
            said = self.switch(VERSIONS / before["hash"])
            STATE_BEFORE.unlink(missing_ok=True)  # once: what is changed from here on counts
            if said:
                with contextlib.suppress(UpdateError):  # it may have stopped halfway, with the app off
                    self.router.restart()
            why += f" Version {before['number']} did not start again either." if said else f" The app is back on version {before['number']}."
            log = log or said
        else:
            said = ""
            CURRENT.unlink(missing_ok=True)
        if not said:  # else the next start of the router tries again
            UNFINISHED.unlink()
        self.result(False, why, log)
        self.tidy(without=VERSIONS / note["target"]["hash"])

    def undo_unfinished(self) -> None:
        note = json.loads(UNFINISHED.read_text())
        self.undo(note, f"The update to version {note['target']['number']} was interrupted.")

    def tidy(self, without: Path | None = None) -> None:
        """Keep the last few versions that ran, and not `without`, which does not."""
        folders = sorted((f for f in VERSIONS.iterdir() if f != CURRENT.resolve()), key=lambda f: f.stat().st_mtime, reverse=True)
        kept = [f for f in folders if f != without][:KEEP - 1]
        for folder in folders:
            if folder not in kept:
                shutil.rmtree(folder)

    def result(self, ok: bool, text: str, log: str = "") -> None:
        self.status["result"] = {"ok": ok, "text": text.strip(), "log": log, "at": int(time.time())}

    # What it is started for

    def carry_out(self, request: dict) -> None:
        match request:
            case {"do": "check"}:
                self.check()
                if (last := self.status["result"]) and (last["ok"] or last.get("check")):  # what went wrong with an update stays
                    self.status["result"] = None
            case {"do": "to", "hash": str(wanted)}:
                target = next((c for c in self.status["newer"] + self.status["earlier"] if c["hash"] == wanted), None)
                if not target:
                    raise UpdateError("That version is not in the list any more.")
                self.start(target)
            case _:
                raise UpdateError("The app asked for something unknown.")

    def finish(self) -> None:
        self.status["doing"] = None
        self.look()
        self.save()

    def clean_up(self) -> None:
        """After one that was cut short."""
        shutil.rmtree(PARTIAL, ignore_errors=True)
        if UNFINISHED.exists():
            self.undo_unfinished()

    def run(self) -> None:
        self.clean_up()
        self.finish()
        while os.path.lexists(REQUEST):  # one may come during another
            self.status["doing"] = {"number": None, "since": int(time.time())}  # before the request goes, so that the page keeps waiting
            self.save()
            request = take_request(REQUEST)
            try:
                self.carry_out(request)
            except Exception as exc:  # whatever it is, the page waits for the end
                shutil.rmtree(PARTIAL, ignore_errors=True)  # it may have filled the storage
                self.result(False, str(exc) if isinstance(exc, UpdateError | OSError) else repr(exc))
                self.status["result"]["check"] = request.get("do") == "check"
            self.finish()

    def newest(self) -> None:
        self.clean_up()
        self.look()
        target = self.check()[0]
        print(f"Installing version {target['number']}. This takes about a minute.", flush=True)
        try:
            self.start(target)
        finally:
            self.finish()
        result = self.status["result"]
        print("\n".join(filter(None, (result["log"], result["text"]))))
        if not result["ok"]:
            raise UpdateError("That did not work. If the settings in /etc/config/adguard-profiles are wrong, correct them and run this again.")

    def ready(self) -> None:
        self.look()
        # Once, for the routers on version 44, whose updater does not know this service. To be deleted in the next version.
        self.router.place(CURRENT.resolve())
        self.router.run("/etc/init.d/adguard-profiles-router", "start")


def take_request(place: Path) -> dict:
    """The app's request, removed. The app may write anything here: follow no link,
    read little, and let carry_out() accept only what it knows."""
    try:
        handle = os.open(place, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        clear_request(place)
        return {}
    try:
        data = os.read(handle, 1000)
    except OSError:  # a folder
        data = b""
    os.close(handle)
    clear_request(place)
    try:
        request = json.loads(data)
    except ValueError:
        return {}
    return request if isinstance(request, dict) else {}


def clear_request(place: Path) -> None:
    if place.is_dir() and not place.is_symlink():
        shutil.rmtree(place)
    else:
        place.unlink(missing_ok=True)


def main() -> int:
    if sys.argv[1:] not in (["run"], ["newest"], ["ready"]):
        print(__doc__, file=sys.stderr)
        return 2
    lock = open(LOCK, "w")  # noqa: SIM115  held until the end
    if sys.argv[1] != "ready":  # that one is asked for during an update
        fcntl.flock(lock, fcntl.LOCK_EX)
    VERSIONS.mkdir(parents=True, exist_ok=True)
    try:
        getattr(Updater(Router()), sys.argv[1])()
    except UpdateError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
