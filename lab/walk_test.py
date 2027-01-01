#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "playwright"]
# ///
"""A parent who taps anything on the pages, in any order.

    ./walk_test.py [SEED] [STEPS]

Each step taps one button, chooses from one list, writes in one field, goes back or
forward, loads the page again, or changes something from another phone. A few answers
of the app get lost. Whenever the page is at rest, it must show what the app has, be the
page that its address says, and have no error, double id or text such as "undefined".
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import agh
import app_test
from app_test import IPAD, LAPTOP, PASSWORD, PHONE, App

# What ends the walk, or needs a file or another person
LEAVE_OUT = "#log-out, #change-password, #about, [href], [data-close], #start-pairing"
LOOK = """async () => {
  const fair = await (await fetch('/api/state')).json(), wrong = [], seen = {};
  if (fair.error) return ['the app says ' + fair.error];
  await refresh();
  const shown = box => box && !box.hidden && box.offsetParent !== null, all = [...document.querySelectorAll('[id]')];
  for (const {id} of all) { if (seen[id]) wrong.push('two of #' + id); seen[id] = 1; }
  const place = location.hash.slice(1).split('/')[0], want = {'': 'home', device: 'one', profiles: 'library', history: 'history', notices: 'notices'}[place];
  for (const id of ['home', 'one', 'library', 'history', 'notices']) if ($(id).hidden !== (id !== want)) wrong.push(`#${place} shows ${id} ${!$(id).hidden}`);
  if ($('sheet').open !== Boolean(open)) wrong.push('a sheet without what it is about');
  if (shown($('to-notices')) && Number($('bell').textContent) - fair.problems.length >>> 1) wrong.push(`${fair.problems.length} problems, bell ${$('bell').textContent}`);  // and one if the clock differs
  if (document.querySelector('.busy')) wrong.push('still busy: ' + document.querySelector('.busy').outerHTML.slice(0, 120));
  const {scrollWidth, clientWidth} = document.documentElement;  // a phone's innerWidth grows with the page
  if (scrollWidth > clientWidth) wrong.push(`wider than the screen by ${scrollWidth - clientWidth}`);
  const odd = /undefined|NaN|\\bnull\\b|\\[object|Infinity|Invalid Date/.exec(document.body.innerText);
  if (odd) wrong.push('says ' + document.body.innerText.slice(Math.max(0, odd.index - 60), odd.index + 40));
  const cards = [...fair.devices, fair.others], colours = {};
  for (const d of cards) {
    const switches = document.querySelectorAll(`[data-net="${d.mac}"]`), lists = document.querySelectorAll(`select[data-set="${d.mac}"]`);
    if (!$('home').hidden && (switches.length !== 1 || lists.length !== 1) && !$('one').innerHTML) wrong.push(`${d.name} has ${switches.length} switches, ${lists.length} lists`);
    for (const s of switches) if (shown(s) && s.getAttribute('aria-checked') !== String(d.internet.mode === 'on')) wrong.push(`${d.name}: internet ${d.internet.mode}, switch ${s.getAttribute('aria-checked')}`);
    for (const l of lists) if (shown(l) && l.value !== d.mode) wrong.push(`${d.name}: profile ${d.mode}, list ${l.value}`);
    const card = $('net-' + d.mac)?.closest('.device');
    if (shown(card)) (colours[d.internet.mode] ||= new Set()).add(getComputedStyle(card).backgroundColor);
  }
  for (const [mode, them] of Object.entries(colours)) if (them.size > 1) wrong.push(`cards with internet ${mode} have ${[...them]}`);
  const every = fair.devices, off = every.filter(d => d.internet.mode === 'off').length, one = new Set(every.map(d => d.mode)).size === 1;
  for (const s of document.querySelectorAll('[data-net=all]')) if (shown(s) && s.getAttribute('aria-checked') !== String(off < every.length)) wrong.push(`all: ${off} off, switch ${s.getAttribute('aria-checked')}`);
  for (const l of document.querySelectorAll('select[data-set=all]')) if (shown(l) && l.value !== (one ? every[0].mode : '')) wrong.push(`all: list ${l.value}`);
  for (const [id, on] of [['schedules', fair.schedules_on], ['protection', fair.protection?.on]]) if (shown($(id)) && $(id).getAttribute('aria-checked') !== String(on)) wrong.push(`${id} ${on}`);
  return wrong;
}"""
WORDS = ("", "Homework", "a", "<b>x</b>", "example.com\nwww.example.org", "not a domain!", "Ü" * 40, "7", "https://example.net/path", "14:30")
PLANS = lambda state: {d["mac"]: [(p["mode"], p["until"], p["then"]) for p in (d, d["internet"])] for d in [*state["devices"], state["others"]]}


def walk(app: App, seed: int, steps: int) -> int:
    from playwright.sync_api import Error, sync_playwright

    from harness import CHROME_DIR

    dice, said, done, bad = random.Random(seed), [], [], 0
    state = lambda: app.call("/api/state")[1]
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=str(CHROME_DIR / "chrome"))
        page = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True).new_page()
        page.set_default_timeout(4000)
        page.on("pageerror", lambda e: said.append(f"script error: {e.stack or e}"[:600]))
        page.on("dialog", lambda d: d.accept())
        page.goto(f"http://127.0.0.1:{app.port}/")
        page.fill("#password", PASSWORD)
        page.click("#login button")
        page.wait_for_selector(".device")

        def rest(seconds: float) -> None:
            until = time.monotonic() + seconds  # the page's rules for scripts keep wait_for_function out
            while not page.evaluate("typeof state !== 'undefined' && Boolean(state) && working === 0 && !document.querySelector('.busy')"):
                if time.monotonic() > until:
                    raise Error("not at rest after all this time")
                page.wait_for_timeout(50)

        undo = None  # what was set before the last change made here
        for step in range(steps):
            what, was, checks_undo = "", state(), False
            way = dice.random()
            try:
                if way < .06:
                    what = "back"
                    if page.evaluate("Boolean(history.state?.inside)"):
                        page.go_back()
                elif way < .09:
                    what = "forward"
                    page.go_forward()
                elif way < .12:
                    what = "load again"
                    page.reload()
                elif way < .15:
                    what = f"another phone: {dice.choice(was['devices'])['name']}"
                    d, track = dice.choice([*was["devices"], was["others"]]), dice.choice(["profile", "internet"])
                    mode = dice.choice(["on", "off"] if track == "internet" else [x["id"] for x in was["profiles"]])
                    what = f"another phone: {d['name']} {track} {mode}"
                    app.call("/api/modes", {"track": track, "changes": [{"mac": d["mac"], "mode": mode, **({"minutes": 60, "then": next(x["id"] for x in was["profiles"] if x["id"] != mode) if track == "profile" else "on" if mode == "off" else "off"} if dice.random() < .4 else {})}]})
                elif way < .17:
                    size = dice.choice([(320, 640), (390, 844), (1280, 860)])
                    what = f"screen {size}"
                    page.set_viewport_size({"width": size[0], "height": size[1]})
                else:
                    top = "#sheet[open] " if page.evaluate("$('sheet').open") else ""
                    here = [e for e in page.query_selector_all(f"{top}button, {top}select, {top}input, {top}textarea, {top}summary, #toast button")
                            if e.is_visible() and e.is_enabled() and (not e.evaluate(f"e => e.matches({json.dumps(LEAVE_OUT)})") or dice.random() < .2 and e.evaluate("e => e.matches('[data-close]')"))]
                    if not here:
                        what = "nothing to tap"
                        page.reload()
                        continue
                    it = dice.choice(here)
                    kind = it.evaluate("e => e.tagName + (e.type || '')")
                    name = it.evaluate("e => (e.id ? '#' + e.id + ' ' : '') + (e.getAttribute('aria-label') || e.innerText || e.placeholder || '').trim().slice(0, 40).replace(/\\n/g, ' ')")
                    lose = dice.random() < .05
                    if lose:
                        page.route("**/api/*", lambda r: r.abort() if r.request.method == "POST" else r.continue_())
                    if kind.startswith("SELECT"):
                        options = it.evaluate("e => [...e.options].filter(o => !o.disabled).map(o => o.value)")
                        pick = dice.choice(options)
                        what = f"choose {pick} in {name}"
                        it.select_option(pick)
                    elif kind.startswith(("INPUTtext", "TEXTAREA", "INPUTsearch", "INPUTpassword")):
                        word = dice.choice(WORDS)
                        what = f"write {word!r} in {name}"
                        it.fill(word)
                    elif kind == "INPUTfile":
                        what = "no file"
                    else:
                        what = f"tap {name}"
                        checks_undo = not lose and it.evaluate("e => e.closest('#toast') !== null && e.innerText === 'Undo'") and undo is not None
                        it.click(position=None)
                    what += " (answer lost)" if lose else ""
                    page.wait_for_timeout(60)
                    rest(4)
                    if lose:
                        page.unroute_all(behavior="ignoreErrors")
            except Error as e:
                text = str(e).split("\n")[0]
                if not re.search("not attached|intercepts|Timeout|not visible|detached", text):
                    said.append(text)
                what += f" ({text[:80]})"
            done.append(what)
            try:
                page.wait_for_timeout(80)
                rest(8)
                wrong = page.evaluate(LOOK)
                if wrong:  # it may have been between two answers
                    page.wait_for_timeout(700)
                    wrong = page.evaluate(LOOK)
            except Error as e:
                wrong = [str(e).split("Call log")[0][:300]]
            now = state()
            if checks_undo and undo is not None and PLANS(now) != undo and set(PLANS(now)) == set(undo):
                wrong.append(f"undo: {undo} became {PLANS(now)}")
            if PLANS(was) != PLANS(now):
                undo = None if checks_undo or what.startswith("another") else PLANS(was)
            wrong += said
            said.clear()
            if wrong:
                bad += 1
                print(f"  FAIL step {step}: {wrong}\n       after {done[-6:]}", flush=True)
                page.screenshot(path=Path(tempfile.gettempdir()) / f"walk-{seed}-{step}.png")
                if bad >= 8:
                    break
                page.goto(f"http://127.0.0.1:{app.port}/")
        kinds = len({re.sub(r"[\d:]+", "", d) for d in done})
        print(f"  {len(done)} steps, {kinds} different, {bad} failed")
        browser.close()
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("seed", nargs="?", type=int, default=1)
    ap.add_argument("steps", nargs="?", type=int, default=400)
    args = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=app_test.fake_upstream, args=(sock,), daemon=True).start()
    os.environ.pop("STATE_DIRECTORY", None)
    with (agh.TestAGH(upstreams=[f"127.0.0.1:{sock.getsockname()[1]}"]) as server,
          tempfile.TemporaryDirectory(dir=agh.STATE) as folder):
        app = App(server, Path(folder))
        try:
            app.hosts((*IPAD, "iPad"), (*LAPTOP, "laptop"), (*PHONE, "Pixel-9"), ("5c:00:00:00:00:04", "127.0.1.14", "Chromebook"))
            app.call("/api/login", {"password": PASSWORD})
            time.sleep(app_test.FIRST_ROUND)
            for (mac, _), name in ((IPAD, "Blue iPad"), (LAPTOP, "Family laptop"), (PHONE, "Pixel")):
                code, answer = app.call("/api/devices/put", {"mac": mac, "name": name, "mode": "adguard"})
                assert code == 200, answer
            bad = walk(app, args.seed, args.steps)
        finally:
            app.stop()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
