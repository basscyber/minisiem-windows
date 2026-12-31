"""Small, framework-independent authentication primitives for local Mini-SIEM.

This module deliberately does not implement Flask routes or session storage.
The application must keep the verifier and signing secret outside the checkout,
then integrate these primitives with a real server-side session and CSRF flow.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

_SCHEME = "scrypt"
_N = 1 << 14
_R = 8
_P = 1
_DKLEN = 32
_SALT_BYTES = 16
_MAX_PASSWORD_CHARS = 1024
_MAX_VERIFIER_CHARS = 256


def hash_password(password: str) -> str:
    """Return a versioned scrypt verifier; never persist the raw password."""
    if not isinstance(password, str) or len(password) < 16:
        raise ValueError("password must contain at least 16 characters")
    if len(password) > _MAX_PASSWORD_CHARS:
        raise ValueError("password is too long")
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN
    )
    return "$".join((_SCHEME, str(_N), str(_R), str(_P), salt.hex(), derived.hex()))


def verify_password(password: str, verifier: str) -> bool:
    """Verify a stored scrypt record with strict input and cost bounds."""
    if not isinstance(password, str) or not isinstance(verifier, str):
        return False
    if not 1 <= len(password) <= _MAX_PASSWORD_CHARS:
        return False
    if len(verifier) > _MAX_VERIFIER_CHARS:
        return False
    try:
        scheme, n_raw, r_raw, p_raw, salt_hex, digest_hex = verifier.split("$")
        if len(salt_hex) not in (32, 64, 96, 128) or len(digest_hex) != 64:
            return False
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
        if scheme != _SCHEME or n < 1 << 14 or n > 1 << 18 or n & (n - 1):
            return False
        if r != _R or p != _P:
            return False
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
        if not 16 <= len(salt) <= 64 or len(expected) != _DKLEN:
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, MemoryError):
        return False


def new_session_secret() -> str:
    """Generate a persistent signing secret; caller must store it outside Git."""
    return secrets.token_urlsafe(48)


def new_csrf_token() -> str:
    """Generate a high-entropy synchronizer token for a server-side session."""
    return secrets.token_urlsafe(32)


def csrf_token_matches(expected: str, supplied: str) -> bool:
    """Constant-time comparison for a CSRF token bound to the active session."""
    if not isinstance(expected, str) or not isinstance(supplied, str):
        return False
    return hmac.compare_digest(expected, supplied)
