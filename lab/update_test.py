#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# ///
"""Test app/updater.py on a made-up router and GitHub, in a temporary folder.

    ./update_test.py

Updates, going back, versions that do not start, and a power cut at every point
where the updater writes something or does something to the router. However it
ends, the app must run, and once the updater has been started again, on the version
that it says. `Fake` is the router as OpenWrt 25.12 has been seen to behave;
lab/README.md says how to try a change to it on a real one.
"""

from __future__ import annotations

import io
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
sys.dont_write_bytecode = True

import updater

failures = 0


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


class PowerCut(BaseException):
    pass


class Fake(updater.Router):
    """GitHub, and what the router runs. A version's number is what is wrong with it."""
    commits, cut_at, done = 6, None, 0
    broken: dict[int, str] = {}  # noqa: RUF012  number -> "settings", "start", "later" or "updater"
    offline, waits = False, True

    def __init__(self) -> None:
        self.runs: int | None = None
        self.boots = 0

    def step(self) -> None:
        """Something is about to happen."""
        Fake.done += 1
        if Fake.done == Fake.cut_at:
            raise PowerCut

    def setting(self, name: str, default: str) -> str:
        return default

    def number(self, folder: Path) -> int:
        return int((folder / "app/number").read_text())

    def fetch(self, url: str, to: Path) -> None:
        if updater.STATUS.exists():
            Fake.waits = Fake.waits and (updater.REQUEST.exists() or bool(json.loads(updater.STATUS.read_text())["doing"]))
        if self.offline:
            raise updater.UpdateError("GitHub did not answer")
        if "/tarball/" in url:
            number = int(url.rpartition("/")[2], 16)
            with tarfile.open(to, "w:gz") as tar:
                for name, text in (("app/number", number), ("app/updater.py", ""), ("lab/big.txt", "x"), ("profiles.json", "{}")):
                    data = str(text).encode()
                    entry = tarfile.TarInfo(f"owner-repo-abc/{name}")
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
            return
        page = int(url.rpartition("page=")[2])
        numbers = range(self.commits, 0, -1)[(page - 1) * updater.PAGE:page * updater.PAGE]
        to.write_text(json.dumps([{"sha": f"{n:040x}", "commit": {"message": f"feat: change {n}\n\nmore", "committer": {
            "date": "2026-12-26T21:45:00Z"}}} for n in numbers]))

    def accepts(self, folder: Path) -> None:
        self.step()
        if self.broken.get(self.number(folder)) == "settings":
            raise updater.UpdateError("a setting is missing")

    def place(self, folder: Path) -> None:
        self.step()

    def restart(self) -> None:
        self.step()
        self.runs, self.waited = self.number(updater.CURRENT), 0
        self.boots += 1

    def stop(self) -> None:
        self.step()
        self.runs = None

    def answers(self) -> bool:
        return self.runs is not None and self.broken.get(self.runs) != "start"

    def process(self) -> int | None:
        return self.boots * 100 + (self.waited > 20 and self.broken.get(self.runs) == "later")

    def wait(self, seconds: float) -> None:
        self.waited += seconds

    def log(self) -> str:
        return "Traceback"

    def run(self, *command: str, given: dict | None = None) -> str:
        if command[-1] == "ready" and self.broken.get(self.runs) == "updater":
            raise updater.UpdateError("SyntaxError")
        return ""


def ask(router: Fake, request: dict | None) -> dict:
    """Start the updater as the router does, and give back the status file."""
    if request:
        updater.REQUEST.write_text(json.dumps(request))
    program = updater.Updater(router)
    program.run()
    return json.loads(updater.STATUS.read_text())


def fresh(at: int) -> Fake:
    """A router with version `at` on it, and the versions up to 6 on GitHub."""
    shutil.rmtree(updater.HOME)
    updater.VERSIONS.mkdir(parents=True)
    updater.STATE.parent.mkdir()
    updater.STATE.write_text('{"devices": 1}')
    Fake.broken, Fake.cut_at, Fake.commits, Fake.offline = {}, None, at, False
    router = Fake()
    updater.Updater(router).newest()
    Fake.commits, Fake.done, Fake.waits = 6, 0, True
    return router


def to(number: int) -> dict:
    return {"do": "to", "hash": f"{number:040x}"}


def simple() -> None:
    print("Updating and going back")
    router = fresh(4)
    now = json.loads(updater.STATUS.read_text())
    check("the first installation runs", (router.runs, now["installed"]["number"], now["result"]["ok"]) == (4, 4, True), now)
    check("without what the app does not need", not (updater.CURRENT / "lab").exists())
    now = ask(router, None)
    check("started for nothing, it does not even look", not now["newer"] and router.runs == 4, now)
    now = ask(router, {"do": "check"})
    check("a check finds what is new and installs nothing", ([c["number"] for c in now["newer"]], router.runs) == ([6, 5], 4), now)
    now = ask(router, to(6))
    check("an update", (router.runs, now["installed"]["number"], now["newer"], now["result"]["text"]) == (6, 6, [], "Updated to version 6."), now)
    check("the version before stays to go back to", [c["number"] for c in now["earlier"]] == [4], now["earlier"])
    Fake.offline = True
    now = ask(router, to(4))
    check("going back works without internet",
          (router.runs, now["result"]["ok"]) == (4, True) and "Went back to" in now["result"]["text"], now)
    now = ask(router, {"do": "check"})
    check("a check without internet says so", not now["result"]["ok"] and "GitHub" in now["result"]["text"], now)
    Fake.offline = False
    ask(router, {"do": "check"})
    now = ask(router, to(6))
    check("and forward again", router.runs == 6, now)
    for wrong in ({"do": "to", "hash": "../../etc"}, {"do": "auto", "on": True}, ["x"]):
        now = ask(router, wrong)
        check(f"refused: {wrong}", not now["result"]["ok"] and router.runs == 6, now)
    check("at every download the page is told that something is under way", Fake.waits)
    Fake.commits = 240
    now = ask(router, {"do": "check"})
    check("a long history is counted right", (len(now["newer"]), now["newer"][0]["number"]) == (234, 240), len(now["newer"]))
    for number in range(230, 240):
        ask(router, to(number))
    check("only a few versions are kept", len(list(updater.VERSIONS.iterdir())) == updater.KEEP, list(updater.VERSIONS.iterdir()))


def bad_versions() -> None:
    print("Versions that do not work")
    for what in ("settings", "start", "later", "updater"):
        router = fresh(5)
        ask(router, {"do": "check"})
        Fake.broken = {6: what}
        updater.STATE.write_text('{"devices": 2}')
        boots = router.boots
        now = ask(router, to(6))
        check(f"{what}: the one before runs again", (router.runs, now["installed"]["number"], now["result"]["ok"]) == (5, 5, False), now)
        check("  with its devices, and the reason", updater.STATE.read_text() == '{"devices": 2}' and now["result"]["log"], now["result"])
        check("  and it is not offered to go back to", not now["earlier"] and [c["number"] for c in now["newer"]] == [6], now)
        check("  untouched if the settings do not fit", what != "settings" or router.boots == boots, router.boots)
    router = fresh(5)
    Fake.broken = {5: "start", 6: "start"}
    now = ask(router, {"do": "check"}) and ask(router, to(6))
    check("if neither starts, both are named", "6 did not start" in now["result"]["text"] and "5 did not start" in now["result"]["text"], now)


def power_cuts() -> None:
    print("The power goes")
    real = updater.write, updater.os.sync

    def write(path: Path, *rest: object) -> None:
        Fake.step(Fake)
        real[0](path, *rest)

    updater.write = write
    try:
        for what, broken in (("an update", {}), ("an update that does not start", {6: "start"})):
            bad, at = "", 0
            while not bad:
                at += 1
                router = fresh(5)
                ask(router, {"do": "check"})
                Fake.broken, Fake.done, Fake.cut_at = broken, 0, at
                try:
                    ask(router, to(6))
                    break  # there is no such point any more
                except PowerCut:
                    pass
                Fake.cut_at = None
                again = Fake()  # the router starts: the app, then the updater
                again.restart()
                now = ask(again, None)
                if (again.runs != now["installed"]["number"] or again.runs not in (5, 6) or now["doing"] or updater.UNFINISHED.exists()
                        or broken.get(again.runs)):
                    bad = f"cut {at}: runs {again.runs}, {now}"
            check(f"{what}: {at - 1} places to cut it", not bad and at > 6, bad or at)
    finally:
        updater.write, updater.os.sync = real


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        for name in ("HOME", "STATUS", "UNFINISHED", "VERSIONS", "CURRENT", "STATE", "STATE_BEFORE"):
            setattr(updater, name, Path(folder, "home", getattr(updater, name).relative_to("/opt/adguard-profiles")))
        updater.REQUEST = Path(folder, "request")
        updater.HOME.mkdir()
        updater.print = lambda *args, **more: None
        simple()
        bad_versions()
        power_cuts()
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
