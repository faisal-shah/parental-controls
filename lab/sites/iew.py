"""IEW course streaming, signed in: the automated form of whitelist/iew/CHECKLIST.md.

The account comes from IEW_USER and IEW_PASS. Never put it in a file here.
Each check signs in if the session is not, so --only works.
"""

from __future__ import annotations

import os

from playwright.sync_api import Error as PlaywrightError

from harness import Session

BASE = "https://iew.com"
TOOLBOX = "iewtoolbox.lovemygroups.com"
VIDEOS = "a[href*='/dashboard/resource/'][href$='/stream']"


def load(s: Session, url: str) -> None:
    s.page.goto(url, wait_until="load")
    s.page.wait_for_timeout(3000)


def sign_in(s: Session) -> str:
    missing = [name for name in ("IEW_USER", "IEW_PASS") if not os.environ.get(name)]
    if missing:
        raise RuntimeError(f"set {' and '.join(missing)} in the environment")
    load(s, f"{BASE}/dashboard")
    if "/auth/login" not in s.page.url:
        return "already signed in"
    s.page.fill("#email", os.environ["IEW_USER"])
    s.page.fill("#password", os.environ["IEW_PASS"])
    s.page.get_by_role("button", name="LOGIN").click()
    s.page.wait_for_url(f"{BASE}/dashboard")
    return "signed in, dashboard shown"


def videos(s: Session) -> list[str]:
    """Addresses of the videos the account can stream."""
    sign_in(s)
    load(s, f"{BASE}/dashboard/streams")
    s.page.locator(VIDEOS).first.wait_for(state="attached")
    return s.page.eval_on_selector_all(VIDEOS, "es => es.map(a => a.href)")


def check_library(s: Session) -> str:
    return f"{len(videos(s))} videos listed"


STATE = """() => { const v = document.querySelector('video');
    return v ? [v.currentTime, v.videoWidth, v.duration] : [0, 0, 0]; }"""


def advance(s: Session, to: float) -> tuple[float, int]:
    """Wait until playback passes `to` with a picture."""
    position, width = 0.0, 0
    for _ in range(40):
        s.page.wait_for_timeout(1000)
        position, width, _ = s.page.evaluate(STATE)
        if position >= to and width:
            return position, width
    raise AssertionError(f"video stuck at {position:.0f} s, picture width {width}")


def stream(s: Session, url: str) -> str:
    """Play from the start, then from 60% of the way through."""
    load(s, url)
    s.page.locator(".bmpui-ui-hugeplaybacktogglebutton").first.click()
    _, width = advance(s, 10)
    markers = s.page.locator(".bmpui-seekbar-marker").count()
    # Seek on the bar, as a person would: the player ignores a set currentTime.
    target = s.page.evaluate(STATE)[2] * 0.6
    video = s.page.locator("video").first
    video.scroll_into_view_if_needed()
    view = video.bounding_box()  # the controls hide until the pointer is over it
    for x in (0.4, 0.5):
        s.page.mouse.move(view["x"] + view["width"] * x, view["y"] + view["height"] / 2)
    bar = s.page.locator(".bmpui-seekbar").first
    bar.wait_for()
    box = bar.bounding_box()
    s.page.mouse.click(box["x"] + box["width"] * 0.6, box["y"] + box["height"] / 2)
    advance(s, target + 8)
    return f"played 10 s and after a seek, {width}px wide, {markers} chapter markers"


def check_first_video(s: Session) -> str:
    return stream(s, videos(s)[0])


def check_last_video(s: Session) -> str:
    """The other end of the library: another level, possibly another server."""
    return stream(s, videos(s)[-1])


def check_files(s: Session) -> str:
    """Download the first two files; the links redirect to where they live."""
    sign_in(s)
    load(s, f"{BASE}/dashboard/files")
    links = s.page.eval_on_selector_all(
        "a[href*='/dashboard/resource/'][href$='/file']", "es => es.map(a => a.href)")
    received = []
    for url in links[:2]:
        types: list[str] = []
        def note(r, types=types):
            if r.status == 200 and "text/html" not in r.headers.get("content-type", "text/html"):
                types.append(r.headers["content-type"].split(";")[0])
        s.context.on("response", note)
        tab = s.context.new_page()
        try:
            tab.goto(url, wait_until="commit")
        except PlaywrightError:  # a download aborts the navigation
            pass
        tab.wait_for_timeout(3000)
        s.context.remove_listener("response", note)
        tab.close()
        assert types, f"file {url.split('/')[-2]} did not arrive"
        received.append(types[0])
    assert received, "no files listed"
    return f"{len(links)} files listed; received {', '.join(received)}"


def check_toolbox(s: Session) -> str:
    """Signed out only: the Toolbox has its own accounts."""
    load(s, f"{BASE}/toolbox")
    assert TOOLBOX in s.page.url, s.page.url
    text = ""
    for _ in range(20):  # the welcome text is inside a frame
        s.page.wait_for_timeout(1000)
        try:
            text = " ".join(f.inner_text("body", timeout=1000) for f in s.page.frames)
        except PlaywrightError:
            continue
        if "Welcome to the IEW Toolbox" in text:
            break
    assert "Welcome to the IEW Toolbox" in text, "welcome text missing"
    broken = s.broken_images()
    assert not broken, f"broken images: {broken[:3]}"
    return "toolbox front page rendered"


CHECKS = {
    "1-sign-in": sign_in,
    "2-library": check_library,
    "3-video": check_first_video,
    "4-video-last": check_last_video,
    "5-files": check_files,
    "6-toolbox": check_toolbox,
}
