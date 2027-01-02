#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# ///
"""Test app/outside.py: what it says in each way in which the internet can be missing.

    ./outside_test.py

Files stand for what the router's kernel says, and servers on loopback for the internet and AdGuard."""

from __future__ import annotations

import contextlib
import http.server
import socket
import sys
import tempfile
import threading
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
sys.dont_write_bytecode = True

import outside

failures = 0
ROUTE = "Iface\tDestination\tGateway\nwan\t{}\tFE0AA8C0\n"


def check(what: str, ok: bool, detail: object = "") -> None:
    global failures
    failures += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""), flush=True)


class Page(http.server.BaseHTTPRequestHandler):
    status = 204

    def do_GET(self) -> None:
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


def names(server: socket.socket, says: list[int | None]) -> None:
    """AdGuard: answers with this code, or not at all."""
    with contextlib.suppress(OSError):
        while True:
            asked, who = server.recvfrom(512)
            if says[0] is not None:
                server.sendto(asked[:2] + bytes([0x81, 0x80 | says[0]]) + asked[4:], who)


def main() -> int:
    outside.WAIT = .3
    with (tempfile.TemporaryDirectory() as folder, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page) as page,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp):
        threading.Thread(target=page.serve_forever, daemon=True).start()
        udp.bind(("127.0.0.1", 0))
        adguard: list[int | None] = [3]
        threading.Thread(target=names, args=(udp, adguard), daemon=True).start()
        net, proc = Path(folder, "net"), Path(folder, "proc")
        (net / "wan").mkdir(parents=True)
        (proc / "net").mkdir(parents=True)
        carrier, route, six, uptime = net / "wan/carrier", proc / "net/route", proc / "net/ipv6_route", proc / "uptime"
        at = outside.Places("wan", None, udp.getsockname(), net, proc, f"http://127.0.0.1:{page.server_port}/", page.server_address)
        closed = socket.create_server(("127.0.0.1", 0))
        nobody = closed.getsockname()
        closed.close()

        def well() -> None:
            carrier.write_text("1\n")
            route.write_text(ROUTE.format("00000000"))
            uptime.write_text("5000.00 1.00\n")
            Page.status, adguard[0] = 204, 3

        well()
        check("all is well", outside.look(at) == "", outside.look(at))
        adguard[0] = 0
        check("whether that name exists or not", outside.look(at) == "")
        carrier.write_text("0\n")
        check("no cable", outside.look(at) == outside.NO_CABLE)
        carrier.unlink()
        check("the port is switched off", outside.look(at) == outside.NO_CABLE)
        well()
        route.write_text(ROUTE.format("000AA8C0"))
        check("no address", outside.look(at) == outside.NO_ADDRESS)
        six.write_text(f"{'0' * 32} 00 {'0' * 32} 00 {'0' * 32} ffffffff 00000001 00000000 00200200       lo\n")
        check("nor an IPv6 one", outside.look(at) == outside.NO_ADDRESS)
        six.write_text(six.read_text() + f"{'0' * 32} 00 {'0' * 32} 00 fe80{'0' * 27}1 00000400 00000001 00000000 00000003      wan\n")
        check("the Wi-Fi in front does not let it in", outside.look(replace(at, joined="Home")) == outside.NOT_JOINED.format("Home"))
        check("only an IPv6 one", outside.look(at) == outside.ONLY_IPV6)
        well()
        for Page.status in (200, 302, 511):
            check(f"a page to log in ({Page.status})", outside.look(at) == outside.LOGIN)
        well()
        away = replace(at, page=f"http://127.0.0.1:{nobody[1]}/")
        check("nothing outside answers", outside.look(away) == outside.NOTHING)
        unknown = replace(at, page="http://no-such-name.invalid/")
        check("names cannot be looked up", outside.look(unknown) == outside.NO_NAMES)
        check("nor anything reached", outside.look(replace(unknown, by_number=nobody)) == outside.NOTHING)
        for adguard[0], how in ((2, "fails"), (None, "says nothing")):
            check(f"AdGuard {how}", outside.look(at) == outside.ADGUARD)
        check("AdGuard does not run", outside.look(replace(at, names=nobody)) == outside.ADGUARD)
        uptime.write_text("60.00 1.00\n")
        check("just after the start, it is only said to wait", outside.look(at) == outside.NOT_YET)
        well()
        check("and all is well again", outside.look(at) == "")
    print(f"\n{failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
