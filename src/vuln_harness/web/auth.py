"""Single-admin-user auth: create the one account on first run, then a
signed session cookie for every request after login. No extra dependency —
PBKDF2 (stdlib hashlib) for the password, HMAC-SHA256 (stdlib hmac) for the
session token, matching this project's existing "minimal dependencies"
stance.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from fastapi import Cookie, HTTPException

from . import db

SESSION_COOKIE = "vh_session"
SESSION_MAX_AGE_S = 30 * 24 * 3600  # 30 days
_PBKDF2_ITERATIONS = 200_000


def _secret_key() -> bytes:
    path = db.secret_key_path()
    if not path.exists():
        path.write_text(secrets.token_hex(32))
        path.chmod(0o600)
    return bytes.fromhex(path.read_text().strip())


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        salt_hex, _digest_hex = password_hash.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), password_hash)


def make_session_token(username: str) -> str:
    expires_at = int(time.time()) + SESSION_MAX_AGE_S
    payload = f"{username}:{expires_at}"
    sig = hmac.new(_secret_key(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session_token(token: str) -> str | None:
    parts = token.split(":")
    if len(parts) != 3:
        return None
    username, expires_at, sig = parts
    payload = f"{username}:{expires_at}"
    expected = hmac.new(_secret_key(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    if int(expires_at) < time.time():
        return None
    return username


def current_username(vh_session: str | None = Cookie(default=None)) -> str:
    """FastAPI dependency: 401s any request without a valid session cookie."""
    username = verify_session_token(vh_session) if vh_session else None
    if username is None:
        raise HTTPException(401, "not authenticated")
    return username
