"""Private test copy of AdGuard Home, with filtering settings like a home one.

Each instance gets a fresh work directory, binds 127.0.0.1 on free ports and
loads the whitelist under test as its own filter list, the way it is used for real.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Self

import bcrypt
import dns.exception
import dns.message
import dns.query
import dns.rdatatype

# Holds a binary that gets executed, so it must be private to this user.
STATE = Path(os.environ.get("HNW_STATE")
             or Path(os.environ["XDG_RUNTIME_DIR"]) / "hnw-lab")
AGH_VERSION = "v0.107.79"
AGH_SHA256 = "c48f4a43000665484c5ec28177de11a004759b620dae8f77b2aabefc9ef3687f"
if "HNW_AGH" in os.environ:  # VERSION:SHA256, to test another one
    AGH_VERSION, AGH_SHA256 = os.environ["HNW_AGH"].split(":")
AGH_URL = (
    "https://github.com/AdguardTeam/AdGuardHome/releases/download/"
    f"{AGH_VERSION}/AdGuardHome_linux_amd64.tar.gz"
)
FILTER_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
# DoH, because a home router may redirect plain port 53 to its own DNS server.
UPSTREAMS = ["https://1.1.1.3/dns-query", "https://1.0.0.3/dns-query"]
WHITELIST_ID = 1000001
# AdGuard then takes seconds to check the password, as one at home may. With a cheap
# hash, an app that has it checked with every call would pass for a fast one.
HASH_COST = 15


def install() -> tuple[Path, Path]:
    """Fetch the AdGuard Home binary and the ad filter once, into STATE."""
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    binary = STATE / "AdGuardHome" / "AdGuardHome"
    if not binary.exists():
        archive = STATE / "agh.tar.gz"
        urllib.request.urlretrieve(AGH_URL, archive)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != AGH_SHA256:
            raise RuntimeError(f"AdGuard Home checksum mismatch: {digest}")
        subprocess.run(["tar", "-xzf", archive, "-C", STATE], check=True)
        archive.unlink()
    adfilter = STATE / "filter_1.txt"
    if not adfilter.exists():
        urllib.request.urlretrieve(FILTER_URL, adfilter)
    return binary, adfilter


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def config(http_port: int, dns_port: int, pw_hash: str, upstreams: list[str],
           whitelist_path: Path | None) -> dict:
    filters = [{"enabled": True, "url": FILTER_URL, "name": "AdGuard DNS filter", "id": 1}]
    if whitelist_path:
        filters.append({"enabled": True, "url": str(whitelist_path),
                        "name": "Whitelist under test", "id": WHITELIST_ID})
    safe_search = {k: True for k in
                   ("enabled", "bing", "duckduckgo", "ecosia", "google",
                    "pixabay", "yandex", "youtube")}
    return {
        "http": {"address": f"127.0.0.1:{http_port}"},
        "users": [{"name": "lab", "password": pw_hash}],
        "dns": {
            "bind_hosts": ["127.0.0.1"],
            "port": dns_port,
            "ratelimit": 0,
            "upstream_dns": upstreams,
            "bootstrap_dns": ["1.1.1.3"],
            "upstream_mode": "parallel",
            "cache_enabled": True,
            "cache_size": 4194304,
            "hostsfile_enabled": False,
        },
        "querylog": {"enabled": True, "file_enabled": False, "size_memory": 100000,
                     "interval": "24h"},
        "statistics": {"enabled": False, "interval": "24h"},
        "filters": filters,
        "filtering": {
            "safe_search": safe_search,
            "blocked_services": {"schedule": {"time_zone": "Local"}, "ids": ["reddit"]},
            "safe_fs_patterns": [f"{whitelist_path.parent}/*"] if whitelist_path else [],
            "blocked_response_ttl": 10,
            "filters_update_interval": 0,
            "filtering_enabled": True,
            "rewrites_enabled": True,
            "parental_enabled": True,
            "safebrowsing_enabled": True,
            "protection_enabled": True,
        },
        "clients": {"runtime_sources": {k: False for k in
                                        ("whois", "arp", "rdns", "dhcp", "hosts")}},
        "schema_version": 34,
    }


class TestAGH:
    def __init__(self, whitelist: str | None = None, upstreams: list[str] = UPSTREAMS):
        self.whitelist = whitelist
        self.upstreams = upstreams

    def __enter__(self) -> Self:
        binary, adfilter = install()
        self.dir = Path(tempfile.mkdtemp(prefix="agh-", dir=STATE))
        filters = self.dir / "data" / "filters"
        filters.mkdir(parents=True)
        shutil.copy(adfilter, filters / "1.txt")
        whitelist_path = None
        if self.whitelist is not None:
            whitelist_path = self.dir / "userfilters" / "whitelist.txt"
            whitelist_path.parent.mkdir()
            whitelist_path.write_text(self.whitelist)
            (filters / f"{WHITELIST_ID}.txt").write_text(self.whitelist)
        self.http_port, self.dns_port = free_port(), free_port()
        self.user, self.password, self._session = "lab", secrets.token_urlsafe(24), ""
        pw_hash = bcrypt.hashpw(self.password.encode(), bcrypt.gensalt(HASH_COST)).decode()
        conf = self.dir / "AdGuardHome.yaml"
        # JSON is valid YAML.
        conf.write_text(json.dumps(config(self.http_port, self.dns_port, pw_hash,
                                          self.upstreams, whitelist_path), indent=1))
        self.log = (self.dir / "agh.log").open("w")
        self.proc = subprocess.Popen(
            ["setpriv", "--pdeathsig", "TERM", binary, "--no-check-update", "--work-dir", self.dir, "--config", conf],
            stdout=self.log, stderr=subprocess.STDOUT)
        self._wait_ready()
        return self

    def __exit__(self, *exc) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=20)
        self.log.close()
        shutil.rmtree(self.dir)

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                status = self.api("status")
                if status["running"]:
                    self.query("ready.invalid")
                    return
            except (OSError, dns.exception.Timeout):  # not listening or upstream slow
                time.sleep(0.1)
        raise RuntimeError("test AdGuard did not start:\n"
                           + (self.dir / "agh.log").read_text())

    def api(self, path: str, body: dict | None = None, method: str | None = None) -> dict | None:
        """GET, or POST when a body is given, unless `method` says otherwise."""
        if not self._session and path != "login":
            self.api("login", {"name": self.user, "password": self.password})
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.http_port}/control/{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Cookie": self._session, "Content-Type": "application/json"}, method=method)
        with urllib.request.urlopen(req, timeout=20) as r:
            reply = r.read()
            if path == "login":
                self._session = r.headers["Set-Cookie"].partition(";")[0]
        return json.loads(reply) if reply.startswith((b"{", b"[")) else None

    def query(self, name: str, rtype: str = "A") -> dns.message.Message:
        q = dns.message.make_query(name, dns.rdatatype.from_text(rtype))
        return dns.query.udp(q, "127.0.0.1", port=self.dns_port, timeout=15)

    def querylog(self) -> list[dict]:
        return self.api("querylog?limit=100000")["data"]
