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
import zlib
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


def release(tag: str, day: int, preview: bool = False) -> dict:
    return {"tag_name": tag, "name": f"What is new in {tag}", "published_at": f"2026-{1 + day // 28:02}-{1 + day % 28:02}T21:45:00Z", "prerelease": preview}


class Fake(updater.Router):
    """GitHub, and what the router runs. A version's number is what is wrong with it."""
    published, cut_at, done = 6, None, 0  # the versions up to this one are on GitHub
    broken: dict[int, str] = {}  # noqa: RUF012  number -> "settings", "start", "later" or "updater"
    offline, waits, previews = False, True, "0"
    stopped_first = True  # by the service of its own version
    foreign = False  # a version got what a later one had written

    def __init__(self) -> None:
        self.runs: int | None = None
        self.boots = 0

    def step(self) -> None:
        """Something is about to happen."""
        Fake.done += 1
        if Fake.done == Fake.cut_at:
            raise PowerCut

    def setting(self, name: str, default: str) -> str:
        return self.previews if name == "previews" else default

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
        # Besides the versions: a tag that has no release yet, a preview, and a release of another thing
        tags = [f"app-{n}" for n in (*range(1, self.published + 2), 90)]
        if "/git/matching-refs/tags/app-" in url:
            to.write_text(json.dumps([{"ref": f"refs/tags/{t}", "object": {"type": "commit", "sha": f"{int(t[4:]):040x}"}} for t in sorted(tags)]))
        else:
            assert "/releases?" in url, url
            to.write_text(json.dumps([release("app-90", 90, True), release("recorder-9", 80), *(release(t, int(t[4:])) for t in tags[:-2])]))

    def accepts(self, folder: Path) -> None:
        self.step()
        if self.broken.get(self.number(folder)) == "settings":
            raise updater.UpdateError("a setting is missing")

    def place(self, folder: Path) -> None:
        self.step()
        Fake.stopped_first = Fake.stopped_first and self.runs is None

    def restart(self) -> None:
        self.step()
        self.runs, self.waited = self.number(updater.CURRENT), 0
        state = json.loads(updater.STATE.read_text())  # each version writes it in its own way
        Fake.foreign = Fake.foreign or state.get("by", 0) > self.runs
        updater.STATE.write_text(json.dumps(state | {"by": self.runs}))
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
    Fake.broken, Fake.cut_at, Fake.published, Fake.offline = {}, None, at, False
    router = Fake()
    updater.Updater(router).newest()
    Fake.published, Fake.done, Fake.waits = 6, 0, True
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
    Fake.published = 20
    ask(router, {"do": "check"})
    for number in range(10, 20):
        ask(router, to(number))
    check("only a few versions are kept", len(list(updater.VERSIONS.iterdir())) == updater.KEEP, list(updater.VERSIONS.iterdir()))


def what_counts() -> None:
    print("What counts as a version")
    router = fresh(4)
    now = ask(router, {"do": "check"})
    check("no other release, no preview, no tag without a release", [v["number"] for v in now["newer"]] == [6, 5], now["newer"])
    check("it says what is new", now["newer"][0]["says"] == "What is new in app-6", now["newer"][0])
    Fake.previews = "1"
    now = ask(router, {"do": "check"})
    check("a preview for a router that asks for them", [v["number"] for v in now["newer"]] == [90, 6, 5], now["newer"])
    Fake.previews = "0"
    now = ask(router, {"do": "check"})
    check("and only then", [v["number"] for v in now["newer"]] == [6, 5], now["newer"])

    router, real = fresh(4), updater.Updater.ask
    updater.Updater.ask = lambda self, what: []
    now = ask(router, {"do": "check"})
    updater.Updater.ask = lambda self, what: {"message": "rate limit"}
    then = ask(router, {"do": "check"})
    updater.Updater.ask = real
    check("a repository without a version says so", "no version of the app" in now["result"]["text"] and router.runs == 4, now)
    check("so does an answer that is none", "not as expected" in then["result"]["text"], then)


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
        check("  with its devices, and the reason", json.loads(updater.STATE.read_text())["devices"] == 2 and now["result"]["log"], now["result"])
        check("  and it is not offered to go back to", not now["earlier"] and [c["number"] for c in now["newer"]] == [6], now)
        check("  untouched if the settings do not fit", what != "settings" or router.boots == boots, router.boots)
    router = fresh(5)
    Fake.broken = {5: "start", 6: "start"}
    now = ask(router, {"do": "check"}) and ask(router, to(6))
    check("if neither starts, both are named", "6 did not start" in now["result"]["text"] and "5 did not start" in now["result"]["text"], now)


def surprises() -> None:
    print("Something that nobody thought of")
    router = fresh(5)
    ask(router, {"do": "check"})
    for exc in (zlib.error("invalid block type"), RuntimeError("something else")):
        def fails(*_: object, exc: Exception = exc, **more: object) -> None:
            raise exc

        real, updater.tarfile.TarFile.extract = updater.tarfile.TarFile.extract, fails
        now = ask(router, to(6))
        updater.tarfile.TarFile.extract = real
        check(f"it is said, and the app runs on: {exc}", str(exc) in now["result"]["text"] and not now["doing"] and router.runs == 5, now)
    now = ask(router, to(6))
    check("after that it can be installed", router.runs == 6 and now["result"]["ok"], now)


def full_storage() -> None:
    print("The storage is full")
    router, real = fresh(5), updater.write
    ask(router, {"do": "check"})

    def not_status(path: Path, *rest: object) -> None:
        if path == updater.STATUS:
            raise OSError(28, "No space left on device")
        real(path, *rest)

    updater.write = not_status
    ask(router, to(6))
    updater.write = real
    check("what it is at cannot be noted: it does it all the same", router.runs == 6)

    router, real = fresh(5), updater.os.sync
    ask(router, {"do": "check"})

    def no_room() -> None:
        raise OSError(28, "No space left on device")

    updater.os.sync = no_room  # the version is unpacked, but for the last of it
    now = ask(router, to(6))
    updater.os.sync = real
    check("what could not be unpacked is deleted, and the app runs on", not updater.PARTIAL.exists() and router.runs == 5 and "No space" in now["result"]["text"], now)
    now = ask(router, to(6))
    check("with room again, it is installed", router.runs == 6 and now["result"]["ok"], now)

    router = fresh(5)
    ask(router, {"do": "check"})
    place, router.place = router.place, lambda folder: no_room()
    now = ask(router, to(6))
    check("where not even the version before can be put back, the app still runs", router.runs == 5 and not now["result"]["ok"], now)
    check("and that is tried again", updater.UNFINISHED.exists())
    router.place = place
    now = ask(router, None)
    check("at the next start", (router.runs, now["installed"]["number"]) == (5, 5) and not updater.UNFINISHED.exists(), now)


def power_cuts() -> None:
    print("The power goes")
    real = updater.write, updater.os.sync

    def write(path: Path, *rest: object) -> None:
        Fake.step(Fake)
        real[0](path, *rest)

    def sync() -> None:
        about = (updater.PARTIAL / updater.ABOUT).read_text()
        (updater.PARTIAL / updater.ABOUT).write_text("")  # as the storage has it until then
        Fake.step(Fake)
        (updater.PARTIAL / updater.ABOUT).write_text(about)

    updater.write, updater.os.sync = write, sync
    try:
        for what, broken in (("an update", {}), ("an update that does not start", {6: "start"})):
            bad, at = "", 0
            while not bad:
                at += 1
                router = fresh(5)
                ask(router, {"do": "check"})
                Fake.broken, Fake.done, Fake.cut_at, Fake.foreign = broken, 0, at, False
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
                        or broken.get(again.runs) or Fake.foreign):
                    bad = f"cut {at}: runs {again.runs}, with what a later version wrote: {Fake.foreign}, {now}"
            check(f"{what}: {at - 1} places to cut it", not bad and at > 6, bad or at)
    finally:
        updater.write, updater.os.sync = real


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        for name in ("HOME", "STATUS", "UNFINISHED", "VERSIONS", "CURRENT", "PARTIAL", "STATE", "STATE_BEFORE"):
            setattr(updater, name, Path(folder, "home", getattr(updater, name).relative_to("/opt/adguard-profiles")))
        updater.REQUEST = Path(folder, "request")
        updater.HOME.mkdir()
        updater.print = lambda *args, **more: None
        simple()
        what_counts()
        bad_versions()
        surprises()
        full_storage()
        power_cuts()
    check("each version was stopped before its service was replaced", Fake.stopped_first)
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
