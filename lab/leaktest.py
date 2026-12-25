#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython", "orjson", "playwright"]
# ///
"""Prove the sandboxed browser has no way out but the proxy, and that a test
run leaves this computer's network settings as they were. Exit 0 = all held.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from agh import STATE
from harness import LAB, Session, install
from rules import TEST_DEVICE, whitelist

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def host_state() -> dict[str, str]:
    """This computer's DNS, address, route, proxy and listener configuration."""
    def out(*cmd: str) -> str:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

    proxies = Path.home() / ".config/kioslaverc"
    return {
        "resolv.conf": Path("/etc/resolv.conf").read_text(),
        "resolvectl DNS servers": out("resolvectl", "dns"),
        "addresses": "".join(sorted(line.split("valid_lft")[0] + "\n" for line in
                                    out("ip", "-o", "addr").splitlines()
                                    if " inet " in line)),
        "routes": out("ip", "route"),
        "environment proxy": str({k: v for k, v in os.environ.items()
                                  if k.lower().endswith("_proxy")}),
        "desktop proxy (kioslaverc)": proxies.read_text() if proxies.exists() else "",
        "NetworkManager connections": out("nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE",
                                          "connection", "show", "--active"),
    }


def network() -> tuple[str, str]:
    """Addresses of this computer's router and DNS server."""
    routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "default"]))
    servers = subprocess.check_output(["resolvectl", "dns"], text=True).split()
    router = routes[0]["gateway"]
    return router, next((s for s in servers if s.count(".") == 3), router)


def probe(sandboxed: bool, ports: list[int]) -> dict:
    args = ["/opt/app/probe.py" if sandboxed else str(LAB / "probe.py"),
            *network(), *map(str, ports)]
    if not sandboxed:
        return json.loads(subprocess.check_output(["/usr/bin/python3", "-I", *args]))
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        app = Path(tmp) / "app"
        app.mkdir()
        shutil.copy(LAB / "probe.py", app)
        sock = Path(tmp) / "proxy.sock"
        sock.touch()
        env = {"PATH": "/usr/bin", "HNW_SOCK": str(sock), "HNW_APP": str(app),
               "HNW_PROGRAM": "/usr/bin/python3"}
        return json.loads(subprocess.check_output([LAB / "sandbox.sh", "-I", *args], env=env))


def process_tree(root: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = stat.read_text().rsplit(") ", 1)[1].split()
        except OSError:
            continue
        children.setdefault(int(fields[1]), []).append(int(stat.parent.name))
    found, todo = [], [root]
    while todo:
        pid = todo.pop()
        found.append(pid)
        todo += children.get(pid, [])
    return found


def chrome_processes() -> list[int]:
    found = []
    for pid in process_tree(os.getpid()):
        try:
            if os.readlink(f"/proc/{pid}/exe") == "/opt/app/chrome":
                found.append(pid)
        except OSError:
            continue
    return found


FETCH = """async url => { try { await fetch(url, {mode: 'no-cors'}); return 'loaded'; }
                          catch (e) { return 'failed'; } }"""
WEBRTC = """async () => {
    const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:stun.l.google.com:19302'}]});
    const found = [];
    pc.onicecandidate = e => e.candidate && found.push(e.candidate.candidate);
    pc.createDataChannel('x');
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(r => setTimeout(r, 5000));
    return found;
}"""


def main() -> int:
    install()
    before = host_state()

    with Session(whitelist(["example.com"], TEST_DEVICE)) as s:
        ports = [s.agh.http_port, s.agh.dns_port]
        print("namespace probe (inside sandbox / control on host)")
        inside, outside = probe(True, ports), probe(False, ports)
        check(inside["interfaces"] == ["lo"], f"only loopback inside: {inside['interfaces']}")
        check(inside["routes"] == 0, f"no routes inside (host has {outside['routes']})")
        for what, reachable in inside["reach"].items():
            # The DNS probes and IPv6 may not answer even from the host.
            control = "reachable" if outside["reach"][what] else "no control"
            check(not reachable, f"{what}: blocked inside (host: {control})")

        print("running browser")
        listening = subprocess.check_output(["ss", "-ltunpH"], text=True)
        ours = [line.split()[4] for line in listening.splitlines() if "AdGuardHome" in line]
        check(bool(ours) and all(a.startswith("127.0.0.1:") for a in ours),
              f"test AdGuard listens on loopback only: {sorted(set(ours))}")

        s.page.goto("https://example.com/")
        check("Example Domain" in s.page.title(), "listed site loads through the proxy")
        host_net = os.readlink("/proc/self/ns/net")
        chrome = chrome_processes()
        namespaces = {os.readlink(f"/proc/{p}/ns/net") for p in chrome}
        check(len(chrome) > 2 and len(namespaces) == 1 and host_net not in namespaces,
              f"all {len(chrome)} browser processes are in one private network namespace")

        s.page.goto("about:blank")
        for url, verdict in [
            ("http://1.1.1.1/", "ip-literal"),
            (f"http://{network()[0]}/", "ip-literal"),
            (f"http://127.0.0.1:{s.agh.http_port}/", "ip-literal"),
            (f"http://localhost:{s.agh.http_port}/", None),
            ("https://www.youtube.com/", "blocked"),
            ("https://dns.google/dns-query", "blocked"),
        ]:
            mark = len(s.proxy.entries)
            result = s.page.evaluate(FETCH, url)
            seen = [e["verdict"] for e in s.proxy.entries[mark:]]
            # A refused plain-HTTP request "loads" as the proxy's 403 page.
            ok = bool(seen) and "ok" not in seen and (verdict is None or verdict in seen)
            check(ok, f"browser -> {url.split(str(s.agh.http_port))[0]}: "
                      f"proxy refused ({', '.join(sorted(set(seen))) or 'NOT SEEN'}; fetch {result})")

        candidates = s.page.evaluate(WEBRTC)
        leaked = [c for c in candidates if " typ srflx" in c or " typ relay" in c
                  or "192.168." in c]
        check(not leaked, f"WebRTC obtained no outside candidate ({len(candidates)} gathered)")

        code = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "15", "-w",
                               "%{http_code}", "https://www.youtube.com/"],
                              capture_output=True, text=True, check=False).stdout
        check(code == "200", f"meanwhile this computer still loads youtube.com (HTTP {code})")

        # Open tunnels outlive the listener, so ask for a host with none.
        s.proxy.stop()
        try:
            s.page.goto("https://www.example.com/", timeout=10000)
            check(False, "with the proxy stopped, no new connection is possible")
        except Exception as exc:
            check("ERR_" in str(exc), "with the proxy stopped, no new connection is possible")

    print("this computer, before and after")
    after = host_state()
    for key in before:
        check(before[key] == after[key], f"{key} unchanged")

    print(f"{len(failures)} failed" if failures else "all held")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
