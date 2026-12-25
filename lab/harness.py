"""One isolated browser session: test AdGuard, proxy, sandboxed Chromium."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from playwright.sync_api import Page, Request, sync_playwright

from agh import STATE, TestAGH, install
from proxy import Proxy

LAB = Path(__file__).resolve().parent


def chrome_dir() -> Path:
    """HNW_CHROME_DIR, or the newest Chromium that Playwright has installed."""
    if chosen := os.environ.get("HNW_CHROME_DIR"):
        return Path(chosen)
    found = (Path.home() / ".cache/ms-playwright").glob("chromium-*/chrome-linux64")
    newest = max(found, key=lambda p: int(p.parent.name.split("-")[1]), default=None)
    if newest is None:
        raise RuntimeError("no Chromium found: run `uvx playwright install chromium`")
    return newest


CHROME_DIR = chrome_dir()

BROWSER_ARGS = [
    "--proxy-server=http://127.0.0.1:3128",
    "--proxy-bypass-list=<-loopback>",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    # One renderer for all frames, so a single CDP session sees every initiator.
    "--disable-site-isolation-trials",
    "--autoplay-policy=no-user-gesture-required",
    "--mute-audio",
    "--window-size=1366,900",
]


def short(url: str) -> str:
    """URL without its query string, truncated: enough to say what it was."""
    parts = urlsplit(url)
    if not parts.scheme.startswith("http"):
        return parts.scheme
    return f"{parts.scheme}://{parts.netloc}{parts.path}"[:160]


class Session:
    """Context manager. `rules` is the whitelist list text, or None for none.

    `cookies` is a saved Playwright storage state, to explore a site without
    signing in every time. It holds a live session: keep it out of the project.
    """

    def __init__(self, rules: str | None = None, cookies: Path | None = None):
        self.rules, self.cookies = rules, cookies
        self.requests: list[dict] = []
        self.initiators: list[dict] = []
        self.failures: list[dict] = []
        self.current_step = ""

    def step(self, name: str) -> None:
        self.current_step = self.proxy.step = name

    def __enter__(self) -> Self:
        install()
        self.agh = TestAGH(self.rules).__enter__()
        self.tmp = Path(tempfile.mkdtemp(prefix="run-", dir=STATE))
        sock = self.tmp / "proxy.sock"
        self.proxy = Proxy(self.agh, sock)
        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch(
            executable_path=str(LAB / "sandbox.sh"),
            headless=False,
            args=BROWSER_ARGS,
            env={"PATH": "/usr/bin", "HNW_SOCK": str(sock), "HNW_APP": str(CHROME_DIR)},
        )
        self.context = self.browser.new_context(
            viewport={"width": 1366, "height": 800}, locale="en-US",
            storage_state=self.cookies)
        self.context.set_default_timeout(20000)
        self.context.set_default_navigation_timeout(45000)
        self.context.on("request", self._on_request)
        self.context.on("requestfailed", self._on_failed)
        self.context.on("page", self._attach_cdp)
        self.page = self.context.new_page()
        return self

    def __exit__(self, *exc) -> None:
        self.browser.close()
        self.pw.stop()
        self.proxy.stop()
        self.querylog = self.agh.querylog()
        self.agh.__exit__(None, None, None)
        shutil.rmtree(self.tmp)

    def _attach_cdp(self, page: Page) -> None:
        cdp = self.context.new_cdp_session(page)
        cdp.on("Network.requestWillBeSent", self._on_cdp_request)
        cdp.send("Network.enable")
        # The namespace has only loopback, so Chromium reports itself offline and
        # sites switch to offline behaviour. Network emulation overrides that
        # state; 1 us of latency is the smallest thing that activates it.
        cdp.send("Network.emulateNetworkConditions", {
            "offline": False, "latency": 0.001,
            "downloadThroughput": -1, "uploadThroughput": -1})

    def _on_request(self, request: Request) -> None:
        url = request.url
        if not url.startswith("http"):
            return
        try:
            frame = short(request.frame.url)
        except Exception:  # service worker request: no frame
            frame = "service-worker"
        self.requests.append({
            "t": time.time(), "step": self.current_step, "url": short(url),
            "host": urlsplit(url).hostname, "type": request.resource_type,
            "frame": frame})

    def _on_cdp_request(self, event: dict) -> None:
        url = event["request"]["url"]
        if not url.startswith("http"):
            return
        initiator = event.get("initiator", {})
        by = initiator.get("url")
        stack = initiator.get("stack")
        while not by and stack:
            by = next((f["url"] for f in stack["callFrames"] if f["url"]), None)
            stack = stack.get("parent")
        self.initiators.append({
            "host": urlsplit(url).hostname, "by": short(by) if by else None,
            "document": short(event.get("documentURL", "")),
            "kind": initiator.get("type")})

    def _on_failed(self, request: Request) -> None:
        if request.url.startswith("http"):
            self.failures.append({
                "step": self.current_step, "url": short(request.url),
                "host": urlsplit(request.url).hostname,
                "type": request.resource_type, "error": request.failure})

    def videos(self) -> list[tuple[str, float, int]]:
        """(media host, position, picture width) of every video with a source."""
        found = []
        for frame in self.page.frames:
            try:
                found += frame.evaluate("""() => [...document.querySelectorAll('video')]
                    .filter(v => v.currentSrc).map(v =>
                        [new URL(v.currentSrc.replace(/^blob:/, '')).host,
                         v.currentTime, v.videoWidth])""")
            except Exception:  # frame navigated away
                pass
        return found

    def player_text(self) -> str:
        """Visible text of embedded YouTube players: errors and challenges."""
        text = []
        for frame in self.page.frames:
            if "youtube" in frame.url:
                try:
                    text.append(frame.inner_text("body", timeout=2000))
                except Exception:  # frame navigated away
                    pass
        return " ".join(" ".join(text).split())

    def broken_images(self) -> list[str]:
        """Images that finished loading with nothing to show, in any frame."""
        found = []
        for frame in self.page.frames:
            try:
                found += frame.eval_on_selector_all(
                    "img", """imgs => imgs.filter(i => i.currentSrc && i.complete
                        && i.naturalWidth === 0 && i.getClientRects().length)
                        .map(i => i.currentSrc)""")
            except Exception:  # frame navigated away
                pass
        return [short(u) for u in found]
