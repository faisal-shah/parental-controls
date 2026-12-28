#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "playwright", "tldextract"]
# ///
"""Test the recorder: the extension in Chromium on made-up sites, and what sort.py
makes of its file and of the files that phones export.

    ./recorder_test.py --shots DIR      also save pictures of the extension's page
    ./recorder_test.py --adguard        also compare sort.py's reading of the ad list
                                        with AdGuard's own; needs what run.py needs

The browser reaches nothing but the server in this program. It has a new profile.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import BrowserContext, Page, sync_playwright

LAB = Path(__file__).resolve().parent
RECORDER = LAB.parent / "recorder"
EXTENSION = RECORDER / "extension"
sys.path.insert(0, str(RECORDER))

SECRET = "s3cret"
# host + path: (type, content). Each made-up name is asked for in one way only.
SITES = {
    "www.school.test/": ("text/html", f"""<!doctype html><title>School</title>
        <link rel=stylesheet href=http://style.test/a.css>
        <img src=http://picture.test/p.png?token={SECRET}><img src=http://gone.test/x.png><img src=http://moved.test/p.png>
        <script src=http://script.test/s.js></script><iframe src=http://frame.test/></iframe>
        <a id=out href=http://opened.test/{SECRET} target=_blank>Open</a><a id=quiet href=http://quiet.test/ target=_blank rel="noopener noreferrer">Open</a>
        <a id=leave href=http://elsewhere.test/>Leave</a>"""),
    "www.school.test/worker.js": ("text/javascript", "fetch('http://worker.test/')"),
    "www.school.test/sw.js": ("text/javascript", """oninstall = () => skipWaiting(); onactivate = e => e.waitUntil(clients.claim());
        onmessage = () => fetch('http://background.test/');"""),
    "style.test/a.css": ("text/css", "@font-face{font-family:F;src:url(http://font.test/f.woff2)} body{font-family:F}"),
    "script.test/s.js": ("text/javascript", """
        fetch('http://data.test/?q=1'); new WebSocket('ws://socket.test/'); navigator.sendBeacon('http://beacon.test/', 'x');
        new Worker('http://www.school.test/worker.js');
        const stop = new AbortController(); fetch('http://slow.test/', {signal: stop.signal}).catch(() => 0); setTimeout(() => stop.abort(), 200);
        window.open && (window.pop = () => window.open('http://popup.test/'));
        window.background = async () => { await navigator.serviceWorker.register('/sw.js'); (await navigator.serviceWorker.ready).active.postMessage(1); };"""),
    "frame.test/": ("text/html", "<img src=http://inside-frame.test/p.png>"),
    "opened.test/" + SECRET: ("text/html", "<title>Opened</title><img src=http://opened-picture.test/p.png>"),
    "quiet.test/": ("text/html", "<title>Quiet</title>"),
    "popup.test/": ("text/html", "<title>Popup</title>"),
    "elsewhere.test/": ("text/html", "<title>Elsewhere</title><img src=http://elsewhere-picture.test/p.png>"),
    "later.test/": ("text/html", "<title>Later</title>"),
    "again.test/": ("text/html", "<title>Again</title>"),
    "awake.test/": ("text/html", "<title>Awake</title>"),
    "other.test/": ("text/html", """<title>Other tab</title><script>setInterval(() => fetch('http://other-data.test/'), 100);
        navigator.serviceWorker.register('/sw.js')</script>"""),
    "other.test/sw.js": ("text/javascript", "setInterval(() => fetch('http://other-background.test/'), 100)"),
}
LOADED = {"www.school.test", "style.test", "font.test", "picture.test", "gone.test", "moved.test", "landed.test", "script.test", "data.test",
          "socket.test", "beacon.test", "worker.test", "slow.test", "frame.test", "inside-frame.test"}

checks = {"ok": 0, "FAILED": 0}


def check(name: str, right: object, seen: object = "") -> None:
    result = "ok" if right else "FAILED"
    checks[result] += 1
    print(f"{result:6} {name}{'' if right else f': {seen}'}", flush=True)


def until(true: Callable[[], object], seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if true():
            return True
        time.sleep(0.05)
    return False


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        host = self.headers["Host"].partition(":")[0]
        if self.headers.get("Upgrade") == "websocket":
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
            self.end_headers()
            self.rfile.read(1)
            return
        if host == "slow.test":
            time.sleep(1)
        moved = host == "moved.test"
        kind, text = SITES.get(host + self.path, ("text/plain", ""))
        self.send_response(302 if moved else 200)
        if moved:
            self.send_header("Location", "http://landed.test/p.png")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(text.encode())))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "max-age=3600")
        self.end_headers()
        self.wfile.write(text.encode())

    do_POST = do_GET

    def log_message(self, *_: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_: object) -> None:
        """A page that goes away in the middle of an answer is no fault."""


class Browser:
    """Chromium with the extension, and its page as the button would show it."""

    def __init__(self, playwright, folder: Path, port: int):
        from harness import CHROME_DIR
        self.context: BrowserContext = playwright.chromium.launch_persistent_context(
            folder, executable_path=str(CHROME_DIR / "chrome"), headless=False, accept_downloads=True, args=[
                "--headless=new", "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable", f"--load-extension={EXTENSION}", f"--disable-extensions-except={EXTENSION}", "--no-sandbox",
                f"--host-resolver-rules=MAP gone.test ~NOTFOUND, MAP *.test 127.0.0.1:{port}, MAP * ~NOTFOUND",
                "--unsafely-treat-insecure-origin-as-secure=http://www.school.test,http://other.test"],
            env={k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")},  # never on a real screen
            ignore_default_args=["--disable-extensions", "--disable-popup-blocking"])
        until(lambda: self.context.service_workers)
        self.id = self.context.service_workers[0].url.split("/")[2]
        self.helper = self.context.new_page()
        self.helper.goto(f"chrome-extension://{self.id}/manifest.json")

    def ask(self, script: str, *arg: object) -> object:
        """Run it in a page of the extension that is no part of the recorder."""
        return self.helper.evaluate(script, *arg)

    def tab(self, page: Page) -> int:
        return self.ask("url => chrome.tabs.query({}).then(all => all.find(t => (t.url || 'about:blank') === url).id)", page.url)

    def popup(self, page: Page, width: int = 380) -> Page:
        """The extension's page, opened on another tab: a real popup closes when a test looks away."""
        shown = self.context.new_page()
        shown.set_viewport_size({"width": width, "height": 600})
        shown.add_init_script(f"chrome.tabs.query = async () => [await chrome.tabs.get({self.tab(page)})]")
        shown.goto(f"chrome-extension://{self.id}/popup.html")
        shown.wait_for_function("document.querySelector('#recordings').children.length || !document.querySelector('#new').hidden || !document.querySelector('#elsewhere').hidden")
        return shown

    def recordings(self) -> dict[str, dict]:
        """What is stored, by name."""
        return {r["name"]: r for r in self.ask("() => chrome.storage.local.get()").values()}

    def domains(self, name: str) -> dict[str, dict]:
        return self.recordings()[name]["domains"]


def has(browser: Browser, name: str, wanted: set[str]) -> bool:
    return until(lambda: name in browser.recordings() and wanted <= browser.domains(name).keys())


def extension(folder: Path, shots: Path | None) -> Path:
    server = Server(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def shot(page: Page, name: str) -> None:
        if shots:
            for scheme in ("light", "dark"):
                page.emulate_media(color_scheme=scheme)
                page.screenshot(path=shots / f"{name}-{scheme}.png", full_page=True)

    with sync_playwright() as p:
        b = Browser(p, folder / "profile", port)
        other, page = b.context.new_page(), b.context.new_page()
        other.goto("http://other.test/")
        page.goto("http://www.school.test/")
        page.wait_for_timeout(500)

        blank = b.context.new_page()
        popup = b.popup(blank)
        check("a tab without a site offers nothing to record", popup.locator("#elsewhere").is_visible() and not popup.locator("#new").is_visible())
        popup.close()

        popup = b.popup(page)
        check("the name is suggested from the site", popup.locator("#name").input_value() == "school.test", popup.locator("#name").input_value())
        shot(popup, "new")
        popup.locator("#name").fill("   ")
        popup.get_by_text("Record this tab").click()
        popup.locator("#error").wait_for()
        check("a recording needs a name", "a name" in popup.locator("#error").inner_text() and not b.recordings())
        popup.locator("#name").fill("My School")
        popup.get_by_text("Record this tab").click()
        check("all that the page asks for is recorded, also what was in the cache", has(b, "My School", LOADED), LOADED - b.domains("My School").keys())
        popup.get_by_text("Done, save file").wait_for()
        page.wait_for_timeout(1500)
        shot(popup, "recording")
        rows = b.domains("My School")
        check("nothing of another tab, nor of its background program", rows.keys() == LOADED, rows.keys() - LOADED)
        kinds = {d: rows[d]["kinds"][0] for d in rows}
        want = {"www.school.test": "page", "frame.test": "frame", "style.test": "style", "font.test": "font", "script.test": "script", "socket.test": "websocket",
                "data.test": "data", "beacon.test": "ping", "picture.test": "image", "worker.test": "data", "landed.test": "image"}
        check("with what kind of thing it was", all(kinds[d] == k for d, k in want.items()), kinds)
        by = {d: rows[d]["by"] for d in rows}
        check("and who asked", by["data.test"] == ["www.school.test"] and by["inside-frame.test"] == ["frame.test"], by)
        check("a name that does not resolve has failed", rows["gone.test"]["errors"] == {"net::ERR_NAME_NOT_RESOLVED": 1}, rows["gone.test"])
        check("what the page itself stopped has not", rows["slow.test"]["errors"] == {}, rows["slow.test"])
        check("the button of that tab shows how many", until(lambda: b.ask("tab => chrome.action.getBadgeText({tabId: tab})", b.tab(page)) == str(len(LOADED))))
        check("that of another tab nothing", b.ask("tab => chrome.action.getBadgeText({tabId: tab})", b.tab(other)) == "")
        check("the page shows the number", "15 domains" in popup.locator("summary").inner_text(), popup.locator("summary").inner_text())

        number = b.tab(page)
        page.evaluate("background()")
        check("what the site's background program asks for is recorded", has(b, "My School", {"background.test"}))
        row = b.domains("My School")["background.test"]
        check("and marked as matched by site", row["background"] == row["times"] == 1 and row["by"] == ["www.school.test"], row)

        for link, domain in (("#out", "opened.test"), ("#quiet", "quiet.test")):
            with b.context.expect_page() as opened:
                page.click(link)
            check(f"a tab opened by a link is recorded: {domain}", has(b, "My School", {domain}))
            check("  and its button shows the number", until(lambda new=opened: b.ask("tab => chrome.action.getBadgeText({tabId: tab})", b.tab(new.value))))
        check("  with what it asks for", has(b, "My School", {"opened-picture.test"}))
        with b.context.expect_page() as opened:
            page.evaluate("pop()")
        check("a window opened by a script is recorded", has(b, "My School", {"popup.test"}))
        opened.value.close()
        check("the page counts the tabs", until(lambda: "and 2 more" in popup.locator(".state").inner_text()), popup.locator(".state").inner_text())

        stranger = b.context.new_page()
        stranger.goto("http://www.school.test/")
        stranger.evaluate("fetch('http://stranger.test/')")
        stranger.wait_for_timeout(1000)
        check("the same site in another tab is not", "stranger.test" not in b.domains("My School"))
        stranger.close()
        page.goto("about:blank")
        page.wait_for_timeout(700)
        check("the button still shows the number on a page that asks for nothing", b.ask("tab => chrome.action.getBadgeText({tabId: tab})", number))

        # Chrome stops the extension's program when nothing happens for a while.
        before = b.domains("My School")
        stop_worker(b)
        page.goto("http://awake.test/")
        check("recording goes on after Chrome has stopped the extension's program", has(b, "My School", {"awake.test"}))
        after = b.domains("My School")
        check("and nothing is lost", all(after[d]["times"] >= row["times"] for d, row in before.items()))

        popup.get_by_role("button", name="Pause").click()
        popup.get_by_text("Paused").wait_for()
        check("paused, the buttons show nothing", b.ask("tab => chrome.action.getBadgeText({tabId: tab})", b.tab(page)) == "")
        shot(popup, "paused")
        page.goto("http://later.test/")
        page.wait_for_timeout(1500)
        check("and nothing is recorded", "later.test" not in b.domains("My School"))
        popup.close()

        # A second one, at the same time as the first
        popup = b.popup(page)
        popup.locator("#name").fill("my school")
        popup.get_by_text("Record this tab").click()
        popup.locator("#error").wait_for()
        check("a name is given once", "already" in popup.locator("#error").inner_text() and len(b.recordings()) == 1, popup.locator("#error").inner_text())
        shot(popup, "error")
        popup.locator("#name").fill("Second")
        popup.get_by_text("Record this tab").click()
        check("a second recording starts", has(b, "Second", {"later.test"}))
        third = b.context.new_page()
        third.goto("http://www.school.test/")
        popup2 = b.popup(third)
        popup2.get_by_text("Continue in this tab").click()
        stop_worker(b)
        page.goto("http://again.test/")
        check("two record at once, each its own tab", has(b, "Second", {"again.test"}) and "again.test" not in b.domains("My School") and "www.school.test" not in b.domains("Second"))
        popup2.wait_for_timeout(700)
        shot(popup2, "two")
        third.close()
        popup2.locator(".on").filter(has_text="My School").wait_for(state="detached")
        check("closing its tab pauses a recording", True)
        popup2.close()
        popup.close()

        # Chrome is closed while one records
        before = b.recordings()
        b.context.close()
        b = Browser(p, folder / "profile", port)
        check("recordings are still there after a restart of Chrome", b.recordings() == before)
        page = b.context.new_page()
        page.goto("http://www.school.test/")
        page.wait_for_timeout(1000)
        check("and paused", b.recordings() == before)
        popup = b.popup(page)
        card = popup.locator(".recording", has=popup.get_by_role("heading", name="My School"))
        card.get_by_text("Continue in this tab").click()
        check("one can go on", until(lambda: b.domains("My School")["style.test"]["times"] > before["My School"]["domains"]["style.test"]["times"]))
        page.click("#leave")
        check("also to another site", has(b, "My School", {"elsewhere-picture.test"}))
        with popup.expect_download() as saved:
            card.get_by_text("Done, save file").click()
        file = folder / saved.value.suggested_filename
        saved.value.save_as(file)
        check("Done saves a file with the recording's name", file.name == "my-school.json", file.name)
        data = json.loads(file.read_text())
        stored = b.domains("My School")
        check("with every domain", {d.pop("domain"): d for d in data["domains"]} == stored and data["name"] == "My School")
        everything = file.read_text() + json.dumps(b.recordings())
        check("and no address, nor anything in one", SECRET not in everything and "/" not in everything.replace("http://", "/"), everything[:300])
        check("Done stops the recording", "Paused" in card.locator(".state").inner_text())

        card = popup.locator(".recording", has=popup.get_by_role("heading", name="Second"))
        card.get_by_role("button", name="Delete").click()
        check("Delete asks first", card.get_by_text("Delete for good?").is_visible() and "Second" in b.recordings())
        card.get_by_text("Delete for good?").click()
        check("and then deletes that one", until(lambda: b.recordings().keys() == {"My School"}))
        check("the page as well", until(lambda: popup.locator(".recording").count() == 1))

        page.bring_to_front()
        real_popup(b, shots)
        b.context.close()
    server.shutdown()
    return file


def stop_worker(b: Browser) -> None:
    cdp = b.context.new_cdp_session(b.helper)
    running = set()
    cdp.on("ServiceWorker.workerVersionUpdated", lambda e: [running.add(v["versionId"]) if v["runningStatus"] == "running" else running.discard(v["versionId"])
                                                           for v in e["versions"] if b.id in v["scriptURL"]])
    cdp.send("ServiceWorker.enable")
    assert until(lambda: b.ask("1") and running), "the extension's program is not running"
    cdp.send("ServiceWorker.stopAllWorkers")
    check("(the extension's program was stopped)", until(lambda: b.ask("1") and not running), running)
    cdp.detach()


def real_popup(b: Browser, shots: Path | None) -> None:
    """The one that a tap on the button opens."""
    b.ask("() => chrome.action.openPopup()")
    cdp = b.context.new_cdp_session(b.helper)

    def found() -> list[dict]:
        return [t for t in cdp.send("Target.getTargets")["targetInfos"] if t["url"].endswith("/popup.html")]

    check("the button opens the page", until(found))
    session = cdp.send("Target.attachToTarget", {"targetId": found()[0]["targetId"], "flatten": False})["sessionId"]
    answers = []
    cdp.on("Target.receivedMessageFromTarget", lambda e: answers.append(json.loads(e["message"])))

    def ask(number: int, method: str, **params: object) -> dict:
        cdp.send("Target.sendMessageToTarget", {"sessionId": session, "message": json.dumps({"id": number, "method": method, "params": params})})
        until(lambda: (cdp.send("Target.getTargets"), any(a.get("id") == number for a in answers))[1])
        return next(a for a in answers if a.get("id") == number)["result"]

    text = ask(1, "Runtime.evaluate", expression="new Promise(r => setTimeout(() => r(document.body.innerText), 500))", awaitPromise=True)["result"]["value"]
    check("and it knows the tab it was opened on", "Continue in this tab" in text, text)
    if shots:
        (shots / "real-popup.png").write_bytes(base64.b64decode(ask(2, "Page.captureScreenshot")["data"]))


# sort.py

AD_LIST = """! made up
||ads.test^
||beacon.test^
||count*.test^
||tracker.example^
@@||good.tracker.example^|
||wrong.test^
||wrong.test^$badfilter
|exact.example^
"""


def sorting(recorded: Path, folder: Path) -> None:
    import sort

    is_ad = sort.ad_rules(AD_LIST)
    names = {"ads.test": 1, "x.ads.test": 1, "badads.test": 0, "count12.test": 1, "a.count.test": 1, "discount.test": 0, "tracker.example": 1,
             "good.tracker.example": 0, "wrong.test": 0, "exact.example": 1, "not.exact.example": 0}
    check("the ad list is read as AdGuard reads it", all(is_ad(n) == bool(w) for n, w in names.items()), {n: is_ad(n) for n in names})

    shared = {"data.test": "all data"}
    _, rows = sort.read(recorded, None)
    result = sort.sort([rows], [], is_ad, shared)
    groups = {g: set(v) for g, v in result.groups.items()}
    check("the site is the one where Record was tapped", result.sites == ["school.test"], result.sites)
    check("its own domains are one entry", groups["own"] == {"school.test"} and result.groups["own"]["school.test"].hosts == {"www.school.test"}, groups["own"])
    check("ads", groups["ads"] == {"beacon.test"}, groups["ads"])
    check("shared", groups["shared"] == {"data.test"}, groups["shared"])
    check("failed", groups["failed"] == {"gone.test"}, groups["failed"])
    check("other sites", groups["pages"] == {"opened.test", "quiet.test", "popup.test", "elsewhere.test", "awake.test"}, groups["pages"])
    check("what only those asked for", groups["beyond"] == {"opened-picture.test", "elsewhere-picture.test"}, groups["beyond"])
    check("the rest", groups["asked"] == {"style.test", "font.test", "picture.test", "moved.test", "landed.test", "script.test", "socket.test", "worker.test",
                                          "slow.test", "frame.test", "inside-frame.test", "background.test"}, groups["asked"])
    twice = sort.sort([rows, sort.read(recorded, None)[1]], [], is_ad, shared)
    check("two recordings add up", twice.groups["asked"]["style.test"].times == 2 * result.groups["asked"]["style.test"].times)
    check("an entry is the customer's name where each has one", [sort.entry_for(h, sort.read_shared()) for h in (
        "files.s3.amazonaws.com", "s3.amazonaws.com", "cdn.app.web.app", "a.b.example.co.uk", "ajax.googleapis.com", "rr1---x.googlevideo.com")]
        == ["files.s3.amazonaws.com", "s3.amazonaws.com", "app.web.app", "example.co.uk", "ajax.googleapis.com", "googlevideo.com"])
    check("one customer's own name is not shared", not sort.sharing("files.s3.amazonaws.com", sort.read_shared()) and sort.sharing("s3.amazonaws.com", sort.read_shared()))
    unlisted = [d for d in sort.read_shared() if not sort.profiles.DOMAIN.fullmatch(d.removeprefix("*."))]
    check("shared.txt has only domains", not unlisted, unlisted)

    csv = folder / "phone.csv"
    csv.write_text("""IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen
6,10.0.0.2,1,1.2.3.4,443,10001,"Meet, Inc",com.meet.app,TLS,Closed,API.meet.example,1,1,1,1,2026-12-28T10:00:00.000-06:00,2026-12-28T10:00:01.000-06:00
17,10.0.0.2,1,1.2.3.4,8801,10001,"Meet, Inc",com.meet.app,UDP,Active,,1,1,1,1,2026-12-28T10:00:00.000-06:00,2026-12-28T10:00:01.000-06:00
6,10.0.0.2,1,0.0.0.0,443,10001,"Meet, Inc",com.meet.app,TLS,Unreachable,log.meet.example,1,1,1,1,2026-12-28T10:00:00.000-06:00,2026-12-28T10:00:01.000-06:00
6,10.0.0.2,1,1.2.3.4,443,10002,Chat,com.chat,TLS,Closed,chat.example,1,1,1,1,2026-12-28T10:00:00.000-06:00,2026-12-28T10:00:01.000-06:00
""")
    report = folder / "report.ndjson"
    line = {"domain": "api.meet.example", "firstTimeStamp": "2026-12-28T16:15:48Z", "context": "", "timeStamp": "2026-12-28T16:15:59Z", "domainType": 2,
            "initiatedType": "AppInitiated", "hits": 10, "type": "networkActivity", "domainOwner": "", "bundleID": "com.meet.app"}
    access = {"accessor": {"identifier": "com.meet.app", "identifierType": "bundleID"}, "category": "camera", "kind": "intervalBegin", "type": "access"}
    report.write_text("\n".join(json.dumps(x) for x in (access, line, {**line, "bundleID": "com.chat", "domain": "chat.example"})) + "\n")
    for file, app in ((csv, "com.meet.app"), (csv, "meet, inc"), (report, "com.meet.app")):
        _, rows = sort.read(file, app)
        result = sort.sort([rows], [], is_ad, {})
        named = {h for g in result.groups.values() for r in g.values() for h in r.hosts}
        check(f"{file.name}: the domains of {app}", named == ({"api.meet.example", "log.meet.example"} if file is csv else {"api.meet.example"}), named)
        check("  and its connections without a name", result.nameless.times == (file is csv), result.nameless)
    for text, wanted, app in ((csv.read_text(), "several apps", None), (csv.read_text(), "no app called", "Zoom"), ("hello", "not a recording", None),
                              ("{}", "not a recording", None), ('{"site-recording": 1, "name": "x"}', "damaged", None), ("[1]", "not a recording", None)):
        bad = folder / "bad"
        bad.write_text(text)
        try:
            sort.read(bad, app)
            check(f"refused: {wanted}", False, "was read")
        except sort.Unreadable as exc:
            check(f"refused: {wanted}", wanted in str(exc), exc)

    # The program itself, with a made-up ad list in the place of the real one
    cache = folder / "home" / ".cache" / "site-recorder" / "ad-list.txt"
    cache.parent.mkdir(parents=True)
    cache.write_text(AD_LIST)
    out = folder / "school.txt"
    run = [sys.executable, RECORDER / "sort.py", recorded, "--save", out]
    env = {**os.environ, "HOME": str(folder / "home")}
    done = subprocess.run(run, check=False, env=env, capture_output=True, text=True)
    check("sort.py writes a list", done.returncode == 0 and out.exists(), done.stderr)
    text = out.read_text()
    domains, wrong = sort.profiles.read_list(text)
    check("that the app can load, with the site's own on", domains == ["school.test"] and not wrong, (domains, wrong))
    on = "\n".join(line.removeprefix("#") if line.startswith("#") and line[1:2] != " " else line for line in text.splitlines())
    domains, wrong = sort.profiles.read_list(on)
    check("and the others too, once their # is gone", {"style.test", "gone.test", "elsewhere.test"} <= set(domains) and "beacon.test" not in domains and not wrong, (domains, wrong))
    done = subprocess.run(run, check=False, env=env, capture_output=True, text=True)
    check("it does not write over a file", done.returncode == 1 and "exists already" in done.stderr and out.read_text() == text, done.stderr)


def adguard() -> None:
    """Names from the list, varied, asked of a real AdGuard and of sort.py."""
    import sort

    from agh import FILTER_URL, TestAGH, install

    _, file = install()
    text = file.read_text()
    check("sort.py reads the list that the lab's AdGuard has", FILTER_URL == sort.AD_LIST)
    # Without the last line: AdGuard skips it in this copy, which does not end it.
    rules = [line for line in text.splitlines()[:-1] if line and line[0] != "!"]
    odd = [r for r in rules if not r.startswith("||") or "*" in r or "$" in r or not r.endswith("^")]
    chosen = random.Random(1).sample(rules, 500) + odd
    names = set()
    for rule in chosen:
        name = rule.removeprefix("@@").partition("$")[0].strip("|^/").replace("*", "1").replace("^", "")
        names |= {n.strip(".") for n in (name, f"x.{name}", f"x{name}", name.partition(".")[2])}
    names = {n for n in names if sort.profiles.DOMAIN.fullmatch(n)}
    is_ad = sort.ad_rules(text)
    with TestAGH() as agh:
        def blocked(name: str) -> bool:
            seen = agh.api(f"filtering/check_host?name={name}")
            return seen["reason"] == "FilteredBlackList"
        differ = {n: is_ad(n) for n in sorted(names) if is_ad(n) != blocked(n)}
    check(f"sort.py and AdGuard agree on {len(names)} names", not differ, differ)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--shots", type=Path, metavar="DIR")
    ap.add_argument("--adguard", action="store_true")
    args = ap.parse_args()
    if args.shots:
        args.shots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="recorder-") as folder:
        sorting(extension(Path(folder), args.shots), Path(folder))
    if args.adguard:
        adguard()
    print(f"{checks['ok']} ok, {checks['FAILED']} failed")
    return bool(checks["FAILED"])


if __name__ == "__main__":
    sys.exit(main())
