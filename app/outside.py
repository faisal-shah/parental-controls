"""Whether the internet is there for the devices, and if it is not, the one thing that a person can do about it.

What can be seen on the router itself comes first, because whatever is asked outside fails too then."""

from __future__ import annotations

import http.client
import secrets
import socket
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

PAGE = "http://cp.cloudflare.com/generate_204"  # answers 204 and nothing else, for this purpose
BY_NUMBER = ("1.1.1.1", 443)  # something outside that needs no name
STARTING = 180  # seconds
WAIT = 5

NO_CABLE = "There is no internet: the router's port for it, marked WAN or Internet, has no cable, or the box at the other end is off. Push both ends in until they click."
NOT_JOINED = ("There is no internet: this router cannot join the Wi-Fi {}. Is the box that makes it on? If its password was changed, open Router at the foot of the main page, "
              "choose that Wi-Fi again and type the new one.")
NO_ADDRESS = ("There is no internet: the box at the other end of the cable gives this router no address. Take that box's power out for a minute, plug it in "
              "and wait until it is ready. If that does not help, put the cable into your internet company's router, not into the modem.")
ONLY_IPV6 = ("Most sites do not open: your internet company gives this router only the new kind of address, IPv6. Put the cable into that company's "
             "router, not into the modem.")
LOGIN = ("There is no internet yet: the network that this router is connected to wants you to log in or to agree to something first. Connect a phone to "
         "that network, without this router, and do it there.")
NOTHING = ("There is no internet, although this router is connected. Look at a device that uses your internet company's own Wi-Fi. If that has none either, "
           "ask the company. If it has, look in the company's app whether this router is paused as a new device.")
NO_NAMES = ("No site opens: the internet is there, but the servers that say where a site is, 1.1.1.3 and 1.0.0.3, do not answer this router. Your internet "
            "company may block them. On the router's own page they are under Network > Interfaces > wan > Advanced settings.")
ADGUARD = ("New sites do not open: the internet is there, but AdGuard gets no answer about them. If this stays for some minutes, open AdGuard: Settings > General "
           "settings, and switch off its browsing security and parental control web services until it works again. Its lists go on blocking.")
NOT_YET = "The router has just started. The internet is there in a minute or two."


@dataclass(frozen=True)
class Places:
    """Where to look."""
    device: str  # the router's port for the internet
    joined: str | None  # the Wi-Fi by which the internet comes instead
    names: tuple[str, int]  # AdGuard, as the devices ask it
    devices: Path = Path("/sys/class/net")
    proc: Path = Path("/proc")
    page: str = PAGE
    by_number: tuple[str, int] = BY_NUMBER


def look(at: Places) -> str:
    """What is wrong, in words for the page, or nothing."""
    wrong = on_router(at) or beyond(at)
    return NOT_YET if wrong and float((at.proc / "uptime").read_text().split()[0]) < STARTING else wrong


def on_router(at: Places) -> str:
    plugged = False
    try:
        plugged = (at.devices / at.device / "carrier").read_text().strip() == "1"
    except OSError:  # switched off
        pass
    if not plugged and not at.joined:
        return NO_CABLE
    if any(line.split()[1] == "00000000" for line in (at.proc / "net/route").read_text().splitlines()[1:]):
        return ""
    if at.joined:
        return NOT_JOINED.format(at.joined)
    six = at.proc / "net/ipv6_route"
    routes = [line.split() for line in six.read_text().splitlines()] if six.exists() else []
    return ONLY_IPV6 if any(r[0] == "0" * 32 and r[1] == "00" and r[-1] != "lo" for r in routes) else NO_ADDRESS


def beyond(at: Places) -> str:
    url = urllib.parse.urlsplit(at.page)
    page = http.client.HTTPConnection(url.hostname, url.port, timeout=WAIT)
    try:
        page.request("GET", url.path)
        if page.getresponse().status != 204:
            return LOGIN
    except (OSError, http.client.HTTPException) as exc:
        return NO_NAMES if isinstance(exc, socket.gaierror) and connects(at.by_number) else NOTHING
    finally:
        page.close()
    return "" if finds_names(at.names) else ADGUARD


def connects(to: tuple[str, int]) -> bool:
    try:
        socket.create_connection(to, WAIT).close()
    except OSError:
        return False
    return True


def finds_names(server: tuple[str, int]) -> bool:
    """Whether AdGuard has an answer about a name that it has not been asked for before: what it remembers proves nothing."""
    number, name = secrets.token_bytes(2), (f"check-{secrets.token_hex(4)}", "example", "com")
    asked = number + bytes.fromhex("01000001000000000000") + b"".join(bytes([len(part)]) + part.encode() for part in name) + b"\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(WAIT)
        udp.bind(("127.0.0.1", 0))  # not as one of the devices, among whose lookups it would be
        for _ in range(2):  # one may get lost
            try:
                udp.sendto(asked, server)
                said = udp.recv(512)
            except OSError:
                continue
            if said[:2] == number and said[3] & 15 in (0, 3):  # there is such a name, or not
                return True
    return False
