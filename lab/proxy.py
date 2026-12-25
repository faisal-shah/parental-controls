"""Logging forward proxy, the sandboxed browser's only way out.

Listens on a Unix socket, resolves every name through the test AdGuard and
tunnels without decrypting TLS. Refuses IP literals and non-public addresses,
so nothing on this computer or the LAN is reachable through it.
"""

from __future__ import annotations

import ipaddress
import select
import socket
import socketserver
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import dns.rdatatype

from agh import TestAGH

BLOCKED_ANSWERS = {"0.0.0.0", "::"}


class Proxy(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, agh: TestAGH, path: Path):
        super().__init__(str(path), Handler)
        self.agh = agh
        self.entries: list[dict] = []
        self.step = ""
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()

    def decide(self, host: str) -> tuple[str, list[str]]:
        """Return (verdict, addresses); verdict "ok" means connect."""
        try:
            ipaddress.ip_address(host)
            return "ip-literal", []
        except ValueError:
            pass
        addresses: list[str] = []
        for rtype in ("A", "AAAA"):
            answer = self.agh.query(host, rtype).answer
            addresses = [rr.to_text() for rrset in answer for rr in rrset
                         if rrset.rdtype == dns.rdatatype.from_text(rtype)]
            if BLOCKED_ANSWERS.intersection(addresses):
                return "blocked", []
            if addresses:
                break
        if not addresses:
            return "no-address", []
        if not all(ipaddress.ip_address(a).is_global for a in addresses):
            return "non-public", []
        return "ok", addresses


class Handler(socketserver.BaseRequestHandler):
    server: Proxy

    def handle(self) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            head += chunk
            if len(head) > 1 << 18:
                return
        head, rest = head.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        try:
            method, target, version = lines[0].decode("latin-1").split(" ")
            url = urlsplit(f"//{target}" if method == "CONNECT" else target)
            host, port = url.hostname, url.port or 80
        except ValueError:
            return
        if not host:
            return

        started, error = time.monotonic(), ""
        try:
            verdict, addresses = self.server.decide(host)
        except Exception as exc:  # resolver timeout or malformed name
            verdict, addresses, error = "resolve-error", [], repr(exc)
        entry = {"t": time.time(), "step": self.server.step, "host": host, "port": port,
                 "method": method, "verdict": verdict, "error": error,
                 "seconds": round(time.monotonic() - started, 1)}
        self.server.entries.append(entry)

        try:
            self.forward(entry, method, url, version, addresses, lines, rest)
        except OSError:  # either end went away mid-exchange
            return

    def forward(self, entry, method, url, version, addresses, lines, rest) -> None:
        port = entry["port"]
        upstream = None
        for address in addresses:
            try:
                upstream = socket.create_connection((address, port), timeout=15)
                break
            except OSError as exc:
                entry["verdict"], entry["error"] = "connect-failed", f"{address}: {exc!r}"
        if upstream is None:
            status = "502 Bad Gateway" if addresses else "403 Forbidden"
            self.request.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n"
                                 "Connection: close\r\n\r\n".encode())
            return
        entry["verdict"] = "ok"

        with upstream:
            upstream.settimeout(None)
            if method == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                upstream.sendall(rest)
            else:
                path = url.path or "/"
                if url.query:
                    path += f"?{url.query}"
                # One request per connection: the next one may be for another host.
                headers = [h for h in lines[1:]
                           if not h.lower().startswith((b"proxy-", b"connection:"))]
                request = [f"{method} {path} {version}".encode(), *headers,
                           b"Connection: close"]
                upstream.sendall(b"\r\n".join(request) + b"\r\n\r\n" + rest)
            self.relay(upstream)

    def relay(self, upstream: socket.socket) -> None:
        peers = {self.request: upstream, upstream: self.request}
        try:
            while True:
                readable, _, _ = select.select(list(peers), [], [], 300)
                if not readable:
                    return
                for s in readable:
                    data = s.recv(65536)
                    if not data:
                        return
                    peers[s].sendall(data)
        except OSError:
            return
