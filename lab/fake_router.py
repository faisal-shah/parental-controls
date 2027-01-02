#!/usr/bin/env python3
"""Plays app/router.py for the app's tests: the same answers, without a router and without root.

    fake_router.py FOLDER    do what the request in it asks for, as the event of the app makes the real one do
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import json
import time

import router
import wifi

import fake_air

folder = Path(sys.argv[1])
router.STATUS, router.REQUEST, router.JOINING = (folder / name for name in ("router-status.json", "router-request", "joining.json"))
seen = json.loads(router.STATUS.read_text())
air = fake_air.Air(folder / "air.json")
air.wrong_password = (folder / "wrong-password").exists()
wifi.JOIN = 3
if (folder / "slow").exists():
    wifi.measure = lambda run, measure=wifi.measure: time.sleep(5) or measure(run)
router.run = air.run
router.write = lambda path, text, mode: path.write_text(text)
router.unused = lambda: False
router.SHADOW, adguard = folder / "shadow", folder / "adguard.yaml"
router.change_adguard = lambda change: adguard.write_text(change(adguard.read_text()))
router.move = lambda to: (folder / "moved").write_text(str(to)) and None
router.Around = type("Around", (), {"clash": lambda self, network: None})
router.look = lambda before=None: {key: seen[key] for key in ("lan", "front", "clash", "free", "open")}
if os.fork() == 0:  # the app does not wait for the event
    os.setsid()
    os.close(1)
    os.close(2)
    router.work()
