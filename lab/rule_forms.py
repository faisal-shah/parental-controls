#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["bcrypt", "dnspython"]
# ///
"""Measure how each candidate block-everything rule form behaves in AdGuard Home.

A fake upstream on 127.0.0.1 serves controlled CNAME chains, so the outcome
depends only on the test copy's rules.
"""

from __future__ import annotations

import socket
import sys
import threading

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

from agh import TestAGH

# name -> CNAME target; every other name gets an A record.
CNAMES = {
    "cdn.allowed.example": "edge.thirdparty.example",
    "cloak.allowed.example": "ads.doubleclick.net",
}


def fake_upstream(sock: socket.socket) -> None:
    while True:
        data, addr = sock.recvfrom(4096)
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        name = q.question[0].name.to_text()
        rtype = q.question[0].rdtype
        target = CNAMES.get(name.rstrip("."))
        if target:
            r.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", target + "."))
            name = target + "."
        value = {dns.rdatatype.A: "203.0.113.7", dns.rdatatype.AAAA: "2001:db8::7",
                 dns.rdatatype.HTTPS: "1 . alpn=h2"}.get(rtype)
        if value:
            r.answer.append(dns.rrset.from_text(name, 60, "IN", rtype, value))
        sock.sendto(r.to_wire(), addr)


ALLOW = ["allowed.example", "youtube.com", "youtube-nocookie.com", "reddit.com",
         "doubleclick.net"]
DENY = "|".join(ALLOW[:-1])  # everything but doubleclick.net

FORMS = {
    "exceptions  /.*/ + @@||d^": "/.*/\n" + "".join(f"@@||{d}^\n" for d in ALLOW),
    "denyallow   *$denyallow=": f"*$denyallow={DENY}\n",
    "denyallow+dnstype=~CNAME": f"*$denyallow={DENY},dnstype=~CNAME\n",
    "  same, $important": f"*$denyallow={DENY},dnstype=~CNAME,important\n",
    "  same, limited to $client": f"*$client=127.0.0.1,denyallow={DENY},dnstype=~CNAME\n",
    "  same, other $client": f"*$client=192.0.2.1,denyallow={DENY},dnstype=~CNAME\n",
}

CASES = [
    ("allowed name", "allowed.example", "A"),
    ("allowed name, HTTPS type", "allowed.example", "HTTPS"),
    ("allowed name, AAAA", "allowed.example", "AAAA"),
    ("unlisted name", "other.example", "A"),
    ("unlisted name, AAAA", "other.example", "AAAA"),
    ("unlisted name, HTTPS type", "other.example", "HTTPS"),
    ("CNAME to unlisted CDN", "cdn.allowed.example", "A"),
    ("that CDN name asked directly", "edge.thirdparty.example", "A"),
    ("CNAME to ad-blocklisted name", "cloak.allowed.example", "A"),
    ("ad-blocklisted name", "ads.doubleclick.net", "A"),
    ("blocked service (reddit)", "reddit.com", "A"),
    ("safe search: www.youtube.com", "www.youtube.com", "A"),
    ("safe search: youtube-nocookie", "www.youtube-nocookie.com", "A"),
]


def outcome(agh: TestAGH, name: str, rtype: str) -> str:
    r = agh.query(name, rtype)
    text = [rr.to_text() for rrset in r.answer for rr in rrset]
    if "0.0.0.0" in text or "::" in text:
        return "blocked"
    if any(t.startswith("restrict") for t in text):
        return "restricted"
    if r.rcode() != dns.rcode.NOERROR:
        return dns.rcode.to_text(r.rcode())
    return "resolves" if text else "empty"


def main() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=fake_upstream, args=(sock,), daemon=True).start()
    upstream = [f"127.0.0.1:{sock.getsockname()[1]}"]

    results = {}
    for label, rules in {"no whitelist": None, **FORMS}.items():
        with TestAGH(rules, upstreams=upstream) as agh:
            results[label] = [outcome(agh, n, t) for _, n, t in CASES]

    labels = list(results)
    for i, label in enumerate(labels):
        print(f"F{i} = {label}")
    print()
    print(f"{'case':32}" + "".join(f"{f'F{i}':12}" for i in range(len(labels))))
    for row, (case, _, _) in enumerate(CASES):
        print(f"{case:32}" + "".join(f"{results[x][row]:12}" for x in labels))
    return 0


if __name__ == "__main__":
    sys.exit(main())
