"""Passwords of AdGuard's pages and of the router, as the hashes that both keep. AdGuard takes only
bcrypt, and has no page or API to change a login or add one."""

from __future__ import annotations

import ctypes
import hmac
import secrets
import threading

LEAST = {"adguard": 6, "router": 8}  # characters; AdGuard may have the PIN
MOST = 72  # bytes: bcrypt looks at no more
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
        return (LIBRARY.crypt(password.encode(errors="replace"), how.encode()) or b"").decode()


def wrong(password: object, of: str) -> str:
    """Why this cannot be a password, or nothing."""
    if not isinstance(password, str) or len(password) < LEAST[of]:
        return f"needs at least {LEAST[of]} characters"
    if not password.isprintable():
        return "has a character that cannot be typed"
    if len(password.encode()) > MOST:
        return f"can have at most {MOST} characters"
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
    return isinstance(password, str) and len(kept) > 12 and hmac.compare_digest(crypt(password, kept), kept)  # some answer "" to ""
