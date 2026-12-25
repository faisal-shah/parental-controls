"""Khan Academy, signed out: the automated form of whitelist/khanacademy/CHECKLIST.md.

Every check starts from its own page load, so one failure does not cascade.
A check returns a short description of what it saw, or raises.
"""

from __future__ import annotations

import re

from playwright.sync_api import Error as PlaywrightError

from harness import Session

BASE = "https://www.khanacademy.org"
COURSE = f"{BASE}/math/cc-third-grade-math"
VIDEO_PATH = "/math/cc-third-grade-math/3rd-perimeter/imp-perimeter/v/introduction-to-perimeter"
FIGURE_EXERCISE = f"{COURSE}/3rd-perimeter/imp-perimeter/e/perimeter_1"
EXERCISE = f"{COURSE}/3rd-basic-multiplication/multiply-by-5-or-10/e/multiplying-by-5"
ARTICLE = f"{COURSE}/3rd-perimeter/imp-perimeter/a/perimeter-review"
PROGRAM = (f"{BASE}/computing/computer-programming/programming/drawing-basics/pc/"
           "challenge-simple-snowman")


def dismiss_overlays(s: Session) -> None:
    """Cookie notice and donation takeover appear late and cover the page."""
    for locator in (s.page.locator("#truste-consent-button"),
                    s.page.get_by_test_id("close-donate-banner")):
        if locator.is_visible():
            locator.click()


def load(s: Session, url: str) -> None:
    s.page.goto(url, wait_until="load")
    s.page.wait_for_timeout(5000)
    dismiss_overlays(s)


def page_assets(s: Session) -> None:
    """Fail on unstyled pages, broken images or web fonts that did not load."""
    state = s.page.evaluate("""() => ({
        sheets: document.styleSheets.length,
        display: getComputedStyle(document.querySelector('header') || document.body).display,
        fonts: [...document.fonts].filter(f => f.status === 'loaded').map(f => f.family),
        fontErrors: [...document.fonts].filter(f => f.status === 'error').map(f => f.family)})""")
    broken = s.broken_images()
    assert not broken, f"broken images: {broken[:3]}"
    assert not state["fontErrors"], f"fonts failed: {sorted(set(state['fontErrors']))}"
    assert state["sheets"] and state["fonts"], f"page is unstyled: {state}"


def images_drawn(s: Session, selector: str, minimum: int = 1) -> int:
    s.page.wait_for_function(
        """([sel, min]) => [...document.querySelectorAll(sel)]
            .filter(i => i.complete && i.naturalWidth > 0).length >= min""",
        arg=[selector, minimum])
    return s.page.eval_on_selector_all(selector, "e => e.length")


def check_home(s: Session) -> str:
    load(s, f"{BASE}/")
    assert "Khan Academy" in s.page.title(), s.page.title()
    s.page.get_by_test_id("navbar-search-button").wait_for()
    page_assets(s)
    load(s, COURSE)
    s.page.locator(f"main a[href='{VIDEO_PATH}']").first.wait_for()
    page_assets(s)
    return "home and course page render"


def check_search(s: Session) -> str:
    load(s, f"{BASE}/")
    s.page.get_by_test_id("navbar-search-button").click()
    box = s.page.get_by_test_id("page-search-box")
    box.fill("equivalent fractions")
    box.press("Enter")
    result = s.page.locator("main a[href*=':equivalent-fractions'], "
                            "main a[href*='/equivalent-fractions']").first
    result.wait_for()
    href = result.get_attribute("href")
    dismiss_overlays(s)
    result.click()
    s.page.wait_for_url("**" + href.split("?")[0].rsplit("/", 1)[-1] + "**")
    s.page.locator("main h1").first.wait_for()
    return f"result opened: {s.page.title()}"


def open_lesson(s: Session) -> None:
    load(s, COURSE)
    s.page.locator(f"main a[href='{VIDEO_PATH}']").first.click()
    s.page.wait_for_url("**/introduction-to-perimeter")
    s.page.wait_for_timeout(5000)
    dismiss_overlays(s)


def check_lesson(s: Session) -> str:
    open_lesson(s)
    s.page.get_by_role("heading", name="Perimeter: introduction").first.wait_for()
    s.page.get_by_text("Find perimeter by counting units").first.wait_for()
    page_assets(s)
    return "lesson opened from the course page"


def check_video(s: Session) -> str:
    open_lesson(s)
    player = s.page.locator("iframe.ka-player-iframe, main video").first
    player.wait_for()
    player.evaluate("e => e.scrollIntoView({block: 'center'})")
    s.page.wait_for_timeout(2000)
    position, host = 0.0, ""
    for tick in range(45):
        dismiss_overlays(s)
        if tick in (0, 10) and position == 0:
            box = s.page.locator("iframe.ka-player-iframe, main video").first.bounding_box()
            s.page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        s.page.wait_for_timeout(1000)
        for host, position, width in s.videos():
            if position >= 10 and width > 0:
                return f"played to {position:.0f} s from {host}"
        challenge = s.player_text()
        assert "not a bot" not in challenge, "CHALLENGE: YouTube asks to sign in"
    raise AssertionError(f"video stuck at {position:.1f} s ({host or 'no source'}); "
                         f"player says: {s.player_text()[:200]!r}")


def check_figure(s: Session) -> str:
    load(s, FIGURE_EXERCISE)
    s.page.get_by_test_id("input-with-examples").wait_for()
    count = images_drawn(s, ".perseus-renderer img")
    assert not s.broken_images(), f"broken images: {s.broken_images()[:3]}"
    return f"{count} figure drawn"


def solve(question: str) -> str | None:
    text = " ".join(question.replace("\u200d", " ").split())
    if m := re.search(r"(\d+) × (\d+) =", text):
        return str(int(m[1]) * int(m[2]))
    if m := re.search(r"× (\d+) = (\d+)", text):
        return str(int(m[2]) // int(m[1]))
    if m := re.search(r"(\d+) × .{0,3}= (\d+)", text):
        return str(int(m[2]) // int(m[1]))
    return None


def current_question(s: Session) -> tuple[str, str]:
    """Return (question text, answer), skipping forms the solver cannot read."""
    for _ in range(6):
        s.page.get_by_test_id("input-with-examples").wait_for()
        question = s.page.locator(".perseus-renderer").first
        text = question.inner_text()
        if answer := solve(text):
            return text, answer
        s.page.get_by_test_id("exercise-skip-button").click()
        s.page.wait_for_timeout(2000)
    raise AssertionError(f"no readable question; last was {text!r}")


def check_exercise(s: Session) -> str:
    load(s, EXERCISE)
    _, answer = current_question(s)
    images_drawn(s, ".perseus-renderer img, .perseus-renderer .MathJax", 1)
    s.page.get_by_test_id("input-with-examples").fill(answer)
    s.page.get_by_test_id("exercise-check-answer").click()
    s.page.get_by_test_id("exercise-next-question").wait_for()
    assert not s.broken_images(), f"broken images: {s.broken_images()[:3]}"
    s.page.get_by_test_id("exercise-next-question").click()
    s.page.get_by_test_id("exercise-check-answer").wait_for()
    s.page.wait_for_function(
        "() => document.querySelector('[data-testid=input-with-examples]')?.value === ''")
    return f"answered {answer} correctly, next question shown"


def check_hint(s: Session) -> str:
    load(s, EXERCISE)
    current_question(s)
    s.page.get_by_test_id("input-with-examples").fill("1")
    s.page.get_by_test_id("exercise-check-answer").click()
    s.page.get_by_role("button", name="Show a step").click()
    hint = s.page.locator(".perseus-hint-renderer").first
    hint.wait_for()
    s.page.wait_for_timeout(1000)
    assert hint.inner_text().strip() or hint.locator("img, mjx-container, svg").count(), \
        "hint is empty"
    assert not s.broken_images(), f"broken images: {s.broken_images()[:3]}"
    return "hint shown"


def check_article(s: Session) -> str:
    load(s, ARTICLE)
    s.page.get_by_role("heading", name="Perimeter review").first.wait_for()
    count = images_drawn(s, "main img[src*='ka-perseus']", 3)
    s.page.mouse.wheel(0, 4000)
    s.page.wait_for_timeout(3000)
    page_assets(s)
    return f"article with {count} figures"


def check_programming(s: Session) -> str:
    load(s, PROGRAM)
    editor = s.page.locator(".ace_editor:visible").first
    editor.scroll_into_view_if_needed()
    editor.click()
    s.page.keyboard.press("Control+a")
    s.page.keyboard.insert_text("background(255, 0, 0);")
    for _ in range(20):
        s.page.wait_for_timeout(1000)
        for frame in s.page.frames:
            if "kasandbox.org" not in frame.url:
                continue
            pixel = frame.evaluate("""() => { const c = document.querySelector('canvas');
                return c && [...c.getContext('2d').getImageData(10, 10, 1, 1).data]; }""")
            if pixel == [255, 0, 0, 255]:
                return "program ran in the sandbox frame"
    raise AssertionError("the output canvas never showed the program's result")


CHECKS = {
    "1-search": check_search,
    "2-lesson": check_lesson,
    "3-video": check_video,
    "4-exercise": check_exercise,
    "5-pages": check_home,
    "6-figure": check_figure,
    "7-hint": check_hint,
    "8-article": check_article,
    "9-programming": check_programming,
}


# Breadth coverage for crawl.py: courses spread over every subject area.
COURSES = [
    "math/cc-kindergarten-math", "math/early-math", "math/cc-sixth-grade-math",
    "math/algebra", "math/geometry", "math/statistics-probability",
    "math/ap-calculus-ab", "science/biology", "science/physics",
    "science/chemistry", "science/middle-school-biology",
    "science/cosmology-and-astronomy", "humanities/world-history",
    "humanities/us-history", "humanities/art-history", "humanities/grammar",
    "economics-finance-domain/macroeconomics",
    "economics-finance-domain/core-finance", "computing/computer-science",
    "computing/computers-and-internet", "computing/pixar",
    "test-prep/v2-sat-math", "college-careers-more/personal-finance",
    "partner-content/nasa", "ela/cc-4th-reading-vocab",
]
PER_KIND = {"/v/": 2, "/a/": 2, "/e/": 1}
PROGRAMMING = [f"computing/computer-programming/{track}" for track in (
    "programming", "html-css", "html-css-js", "html-js-jquery", "sql",
    "programming-games-visualizations", "programming-natural-simulations")]
# Talk-throughs, challenges, projects, then the ordinary kinds.
PROGRAMMING_PER_KIND = {"/pt/": 3, "/pc/": 2, "/pp/": 1, "/a/": 1, "/v/": 1, "/e/": 1}


def links(s: Session) -> list[str]:
    return s.page.eval_on_selector_all(
        "main a[href]", "es => es.map(e => new URL(e.href).pathname)")


def discover(s: Session) -> list[str]:
    """Per course: the first videos, articles and exercise from its first units."""
    pages: list[str] = []
    for course in COURSES:
        try:
            load(s, f"{BASE}/{course}")
        except Exception as exc:
            print(f"skipped {course}: {str(exc).splitlines()[0]}")
            continue
        found = links(s)
        units = [p for p in dict.fromkeys(found)
                 if p.startswith(f"/{course}/") and p.count("/") == 3]
        for unit in units[:2]:
            load(s, BASE + unit)
            found += links(s)
        for kind, count in PER_KIND.items():
            chosen = [p for p in dict.fromkeys(found) if kind in p][:count]
            pages += [BASE + p for p in chosen]
        print(f"{course}: {len(units)} units, {len(pages)} pages so far", flush=True)
    return list(dict.fromkeys(pages + discover_programming(s)))


def discover_programming(s: Session) -> list[str]:
    """Per programming track: lessons of each kind; its page lists them all."""
    pages: list[str] = []
    for track in PROGRAMMING:
        load(s, f"{BASE}/{track}")
        found = [p for p in dict.fromkeys(links(s)) if p.startswith(f"/{track}/")]
        for kind, count in PROGRAMMING_PER_KIND.items():
            pages += [BASE + p for p in [p for p in found if kind in p][:count]]
    return pages


# The narration plays through an Audio object that is never put in the page.
TRACK_AUDIO = """() => {
    window.hnwMedia = [];
    const play = HTMLMediaElement.prototype.play;
    HTMLMediaElement.prototype.play = function () {
        window.hnwMedia.push(this);
        return play.apply(this);
    }; }"""


def editor(s: Session):
    box = s.page.locator(".ace_editor:visible").first
    box.wait_for()
    box.scroll_into_view_if_needed()
    return box


def talk_through(s: Session) -> str:
    """Press play; the narration must advance while the code is being typed."""
    code = editor(s).locator(".ace_content")
    before = code.inner_text()
    s.page.evaluate(TRACK_AUDIO)
    button = s.page.locator(".scratchpad-editor-bigplay-button").first
    button.click()
    position, host = 0.0, ""
    for _ in range(90):  # some speak for 45 s before typing
        s.page.wait_for_timeout(1000)
        dismiss_overlays(s)
        playing = s.page.evaluate("""() => window.hnwMedia.filter(a => a.currentTime > 0)
            .map(a => [new URL(a.currentSrc).host, a.currentTime])""")
        if playing:
            host, position = playing[0]
        if position >= 12 and code.inner_text() != before:
            return f"narration plays from {host} and the code is typed"
    raise AssertionError(f"talk-through at {position:.0f} s, code unchanged={code.inner_text() == before}")


# Per editor type: a program that leaves evidence the output frame can show.
PROGRAMS = {
    "pjs": "background(255, 0, 0);",
    "webpage": "<h1>hnwcheck</h1>",
    # The address the jQuery lessons have the learner include.
    "jquery": "<h1>before</h1>\n"
              '<script src="https://ajax.googleapis.com/ajax/libs/jquery/2.1.4/jquery.min.js">'
              "</script>\n<script>$('h1').text('hnw' + 'check');</script>",
    "sql": "CREATE TABLE t (a TEXT);\nINSERT INTO t VALUES ('hnwcheck');\nSELECT * FROM t;",
}


def output_frames(s: Session) -> list:
    """The frames that run the learner's program."""
    found = []
    for frame in s.page.frames:
        f = frame
        while f and "kasandbox.org" not in f.url:
            f = f.parent_frame
        if f:
            found.append(frame)
    return found


def ran(s: Session, kind: str) -> bool:
    for frame in output_frames(s):
        try:
            if kind == "pjs":
                if frame.evaluate("""() => [...document.querySelectorAll('canvas')].some(c => {
                        const p = c.getContext('2d')?.getImageData(c.width/2, c.height/2, 1, 1).data;
                        return !!p && p[0] === 255 && p[1] === 0 && p[2] === 0; })"""):
                    return True
            elif "hnwcheck" in frame.evaluate("() => document.body?.innerText ?? ''"):
                return True
        except PlaywrightError:  # the frame was replaced while the program restarted
            continue
    return False


def program(s: Session) -> str:
    """A challenge or project: type a program and see it run."""
    box = editor(s)
    s.page.wait_for_timeout(3000)
    dismiss_overlays(s)
    urls = [f.url for f in s.page.frames if "kasandbox.org/computer-programming/exec/" in f.url]
    assert urls, "the program sandbox did not load"
    kind = urls[0].split("/exec/")[1].split("?")[0]
    if "/html-js-jquery/" in s.page.url:
        kind = "jquery"
    box.locator(".ace_content").click()
    s.page.keyboard.press("Control+a")
    s.page.keyboard.press("Delete")
    s.page.keyboard.insert_text(PROGRAMS[kind])
    for _ in range(20):
        s.page.wait_for_timeout(1000)
        if ran(s, kind):
            return f"typed {kind} program ran"
    raise AssertionError(f"typed {kind} program produced no output")


def play(s: Session) -> str:
    player = s.page.locator("iframe.ka-player-iframe, main video").first
    player.wait_for()
    player.evaluate("e => e.scrollIntoView({block: 'center'})")
    s.page.wait_for_timeout(1500)
    position, host = 0.0, ""
    for tick in range(30):
        dismiss_overlays(s)
        if tick in (0, 10) and position == 0:
            box = s.page.locator("iframe.ka-player-iframe, main video").first.bounding_box()
            s.page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        s.page.wait_for_timeout(1000)
        for host, position, width in s.videos():
            if position >= 3 and width > 0:
                return f"video {width}px from {host}"
        assert "not a bot" not in s.player_text(), \
            "CHALLENGE: YouTube asks to sign in"
    raise AssertionError(f"video stuck at {position:.1f} s ({host or 'no source'})")


def visit(s: Session, url: str) -> str:
    load(s, url)
    if "/pt/" in url:
        return talk_through(s)
    if "/pc/" in url or "/pp/" in url:
        return program(s)
    s.page.locator("main h1, main h2").first.wait_for()
    if "/v/" in url:
        return play(s)
    for _ in range(12):
        s.page.mouse.wheel(0, 1500)
        s.page.wait_for_timeout(300)
    if "/e/" in url:
        s.page.locator(".perseus-renderer").first.wait_for()
    s.page.wait_for_timeout(2000)
    return "rendered"
