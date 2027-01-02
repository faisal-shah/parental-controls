#!/usr/bin/env python3
"""What the app needs of the router and has no right to do itself. Runs as root, apart from it.

    router.py run    look how the router is connected, and do what the app asked for

adguard-profiles-router.init starts it when a network comes up and when the app leaves a
request. updater.py works the same way for updates.

Until the first device is set up, the router takes it that it is new where it is: each time
it is switched on, it listens and chooses its channels. Later a person decides about them.
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import updater
import wifi

STATUS = Path("/var/run/adguard-profiles-router/status.json")  # in memory: this is written often
REQUEST = Path("/var/run/adguard-profiles/router-request")
LOCK = Path("/var/lock/adguard-profiles-router")
JOINING = updater.HOME / "joining.json"
STATE = updater.HOME / "state"  # the app's


class RouterError(Exception):
    """A reason to show to the person."""


def run(*command: str, given: str | None = None, may_fail: bool = False) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60, check=False, input=given)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RouterError(f"{command[0]}: {exc}") from exc
    if done.returncode and not may_fail:
        raise RouterError(f"{' '.join(command[:3])}: {(done.stderr or done.stdout).strip()[-400:] or 'failed'}")
    return done.stdout.rstrip("\n")


def setting(name: str, default: str = "") -> str:
    try:
        return run("uci", "-q", "get", name)
    except RouterError:  # not set
        return default


def write(path: Path, text: str, mode: int) -> None:
    """The old text or the new, also after a power cut."""
    temporary = path.with_name(path.name + ".new")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        os.fchmod(f.fileno(), mode)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


def look() -> dict:
    """This router's address in the network in front of it, and whether the pages are open to that one."""
    front = None
    for interface in json.loads(run("ubus", "call", "network.interface", "dump"))["interface"]:
        if interface["up"] and interface.get("ipv4-address") and any(r["target"] == "0.0.0.0" and not r["mask"] for r in interface.get("route", [])):
            front = ipaddress.ip_interface("{address}/{mask}".format(**interface["ipv4-address"][0]))
    behind = front and any(front in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    return {"front": str(front) if behind else None, "open": bool(setting("firewall.adguard_pages"))}


def unused() -> bool:
    """Nobody has set up a device yet, so the router may be new in this house."""
    try:
        return not json.loads((STATE / "state.json").read_text())["devices"]
    except FileNotFoundError:
        return True
    except (OSError, ValueError, KeyError):  # damaged: the app has another one
        return False


def carry_out(request: dict, seen: dict) -> tuple[str, Callable[[], object] | None]:
    """What to tell the app, and what to do after that, because it takes long or cuts the app off from whoever
    asked. `seen` is what was measured last."""
    match request:
        case {"do": "measure"}:
            return "Listening.", lambda: wifi.measure(run)
        case {"do": "channels", "channels": dict(wanted)}:
            wifi.set_channels(run, seen, wanted)
            return "Changing the channel.", lambda: wifi.reload(run)
        case {"do": "join"}:
            way = wifi.wanted_way(run, seen, request)
            return "Trying it.", lambda: wifi.switch(run, JOINING, lambda text: write(JOINING, text, 0o600), way)
    raise RouterError("The app asked for something unknown.")


def answer(request: dict, seen: dict) -> tuple[dict, Callable[[], object] | None]:
    try:
        text, after = carry_out(request, seen)
    except (RouterError, wifi.WifiError, OSError) as exc:
        return {"id": request.get("id"), "ok": False, "text": str(exc)}, None
    return {"id": request.get("id"), "ok": True, "text": text}, after


def save(status: dict) -> None:
    STATUS.parent.mkdir(mode=0o755, exist_ok=True)
    write(STATUS, json.dumps(status), 0o644)


def work() -> None:
    try:
        status = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        status = {"result": None, "said": None, "wifi": None}
    if JOINING.exists():
        wifi.go_back(run, JOINING)
        status["said"] = {"ok": False, "text": "The power went while another way to the internet was tried, so it is as before."}
    if not status.get("tuned") and unused() and wifi.there(run):
        save(status | {"doing": {"what": "measure", "since": int(time.time())}})
        try:
            status |= {"wifi": wifi.tune(run), "tuned": True, "said": {"ok": True, "text": "The Wi-Fi is now on the best channels for this place."}}
        except (RouterError, wifi.WifiError, OSError) as exc:  # tried again when the next network comes up
            status["said"] = {"ok": False, "text": str(exc)}
    while True:
        request = updater.take_request(REQUEST) if os.path.lexists(REQUEST) else None
        if request:
            status["result"], after = answer(request, status["wifi"] or wifi.NOTHING)
            if after:
                status |= {"doing": {"what": request["do"], "since": int(time.time())}, "said": None}
            save(status)  # the app waits for this
            if after:
                time.sleep(1)  # and tells its page
                try:
                    done = after()
                    if request["do"] == "measure":
                        status["wifi"], done = done, "The router has listened. What it suggests is under Router."
                    status["said"] = {"ok": True, "text": done}
                except (RouterError, wifi.WifiError, OSError) as exc:
                    status["said"] = {"ok": False, "text": str(exc)}
                status["doing"] = None
        status |= look() | {"wifi": wifi.as_it_is(run, status["wifi"]), "uplink": wifi.joined(run)}
        save(status)
        if not os.path.lexists(REQUEST):  # one may come during another
            return


def main() -> int:
    if sys.argv[1:] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    with open(LOCK, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            work()
        except (RouterError, wifi.WifiError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
