"""One password for the app, AdGuard's pages and the router's own. Each keeps the same bcrypt
hash of it, which is what AdGuard and the router's login can both check. Nobody can turn a
hash back into the password."""

from __future__ import annotations

import ctypes
import hmac
import secrets
import threading

LEAST, MOST = 8, 72  # bcrypt looks at no more bytes than that
LETTERS = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
COST = 10
ONE = threading.Lock()  # crypt() answers in a place that all threads share


def library() -> ctypes.CDLL:
    for name in (None, "libcrypt.so.1", "libcrypt.so.2"):  # OpenWrt's C library has it; elsewhere it is one of its own
        try:
            found = ctypes.CDLL(name)
            found.crypt.restype = ctypes.c_char_p
        except (OSError, AttributeError):
            continue
        return found
    raise SystemExit("this system has no crypt()")


LIBRARY = library()


def crypt(password: str, how: str) -> str:
    with ONE:
        return (LIBRARY.crypt(password.encode(), how.encode()) or b"").decode()


def wrong(password: object) -> str:
    """Why this cannot be a password, or nothing."""
    if not isinstance(password, str) or len(password) < LEAST:
        return f"needs at least {LEAST} characters"
    if len(password.encode()) > MOST:
        return f"can have at most {MOST} characters"
    if not password.isprintable():
        return "has a character that cannot be typed"
    return ""


def hashed(password: str) -> str:
    salt = "".join(secrets.choice(LETTERS) for _ in range(21)) + secrets.choice(".Oeu")  # the last has two bits
    made = crypt(password, f"$2b${COST}${salt}")
    if len(made) != 60:
        raise RuntimeError("crypt() does not know bcrypt")
    return made


def is_hash(text: object) -> bool:
    return isinstance(text, str) and len(text) == 60 and text.startswith(f"$2b${COST}$") and set(text[7:]) <= set(LETTERS)


def fits(password: object, kept: str) -> bool:
    if wrong(password) or not is_hash(kept):
        return False
    return hmac.compare_digest(crypt(password, kept), kept)
