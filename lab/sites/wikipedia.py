"""Wikipedia, signed out: the automated form of whitelist/wikipedia/CHECKLIST.md."""

from __future__ import annotations

from harness import Session

EN = "https://en.wikipedia.org/wiki"
STATE = """() => [...document.querySelectorAll('video, audio')]
    .map(m => [m.currentTime, m.videoWidth || 0]).sort((a, b) => b[0] - a[0])[0]"""


def load(s: Session, url: str) -> None:
    """Open a page and scroll through it, so that lazy pictures load."""
    s.page.goto(url, wait_until="load")
    for _ in range(12):
        s.page.mouse.wheel(0, 1500)
        s.page.wait_for_timeout(250)
    s.page.wait_for_timeout(1500)


def pictures(s: Session) -> int:
    broken = s.broken_images()
    assert not broken, f"{len(broken)} broken images: {broken[:3]}"
    count = s.page.evaluate("[...document.images].filter(i => i.naturalWidth > 40).length")
    assert count, "no pictures"
    return count


def check_front(s: Session) -> str:
    load(s, "https://www.wikipedia.org/")
    return f"{s.page.title()}, {pictures(s)} pictures"


def check_article(s: Session) -> str:
    load(s, f"{EN}/Volcano")
    return f"{pictures(s)} pictures"


def check_search(s: Session) -> str:
    s.page.goto(f"{EN}/Main_Page", wait_until="load")
    box = s.page.locator("input[name=search]:visible").first
    box.click()
    s.page.keyboard.type("photosynth", delay=80)
    s.page.get_by_text("Photosynthesis", exact=True).first.wait_for()
    s.page.goto("https://en.wikipedia.org/w/index.php?fulltext=1&search=leaf+light+energy")
    found = s.page.locator(".mw-search-result").count()
    assert found, "no search results"
    return f"suggestions shown, {found} results"


def check_formulas(s: Session) -> str:
    load(s, f"{EN}/Quadratic_formula")
    widths = s.page.eval_on_selector_all(
        ".mwe-math-element", """es => es.filter(e => !e.parentElement.closest(
                '.mwe-math-element, .mwe-math-mathml-a11y')
            && e.getClientRects().length).map(e => e.getBoundingClientRect().width)""")
    empty = sum(w <= 1 for w in widths)
    assert len(widths) > 50 and not empty, f"{empty} of {len(widths)} formulas empty"
    broken = s.broken_images()
    assert not broken, f"{len(broken)} broken images: {broken[:2]}"
    return f"{len(widths)} formulas"


def check_media(s: Session) -> str:
    """Play a sound and a video on their own pages."""
    done = []
    for page in ("File:En-us-volcano.ogg", "File:Big_Buck_Bunny_4K.webm"):
        s.page.goto(f"{EN}/{page}", wait_until="load")
        s.page.wait_for_timeout(2000)
        s.page.locator(".mw-tmh-play:visible").first.click()
        position = width = 0
        for _ in range(30):
            s.page.wait_for_timeout(500)
            position, width = s.page.evaluate(STATE) or (0, 0)
            if position > 0.4:
                break
        assert position > 0.4, f"{page} did not play"
        done.append(f"{page.split(':')[1]} {position:.1f} s, {width}px")
    return "; ".join(done)


def check_map(s: Session) -> str:
    """The map behind an article's coordinates or map box."""
    load(s, f"{EN}/Houston")
    link = s.page.locator("a.mw-kartographer-map, a.mw-kartographer-maplink").first
    link.scroll_into_view_if_needed()
    link.click()
    s.page.wait_for_timeout(6000)
    tiles = s.page.evaluate("""() => [...document.querySelectorAll('.leaflet-tile, .mw-kartographer-mapDialog-map img')]
        .filter(i => i.naturalWidth > 0).length""")
    assert tiles, "map has no tiles"
    return f"{tiles} map tiles"


def check_mobile(s: Session) -> str:
    load(s, "https://en.m.wikipedia.org/wiki/Moon")
    return f"{pictures(s)} pictures at {s.page.url.split('/wiki')[0]}"


def check_simple(s: Session) -> str:
    load(s, "https://simple.wikipedia.org/wiki/Moon")
    return f"{pictures(s)} pictures"


CHECKS = {
    "1-front": check_front,
    "2-article": check_article,
    "3-search": check_search,
    "4-formulas": check_formulas,
    "5-media": check_media,
    "6-map": check_map,
    "7-mobile": check_mobile,
    "8-simple": check_simple,
}
