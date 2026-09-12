from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi import HTTPException

from vuln_harness.web import auth, db


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VULN_HARNESS_HOME", str(tmp_path / "vh-home"))
    db.init_db()


def test_password_hash_roundtrip():
    h = auth.hash_password("correct-horse")
    assert auth.verify_password("correct-horse", h)
    assert not auth.verify_password("wrong", h)


def test_password_hash_is_salted_differently_each_time():
    assert auth.hash_password("same") != auth.hash_password("same")


def test_session_token_roundtrip():
    token = auth.make_session_token("admin")
    assert auth.verify_session_token(token) == "admin"


def test_session_token_rejects_tampering():
    token = auth.make_session_token("admin")
    username, expires_at, sig = token.split(":")
    forged = f"attacker:{expires_at}:{sig}"
    assert auth.verify_session_token(forged) is None


def test_session_token_rejects_expired():
    payload = f"admin:{int(time.time()) - 10}"
    import hashlib
    import hmac
    sig = hmac.new(auth._secret_key(), payload.encode(), hashlib.sha256).hexdigest()
    expired_token = f"{payload}:{sig}"
    assert auth.verify_session_token(expired_token) is None


def test_current_username_dependency_rejects_missing_cookie():
    with pytest.raises(HTTPException) as exc_info:
        auth.current_username(vh_session=None)
    assert exc_info.value.status_code == 401


def test_current_username_dependency_accepts_valid_cookie():
    token = auth.make_session_token("admin")
    assert auth.current_username(vh_session=token) == "admin"


def test_secret_key_persists_across_calls(tmp_path, monkeypatch):
    monkeypatch.setenv("VULN_HARNESS_HOME", str(tmp_path / "another-home"))
    k1 = auth._secret_key()
    k2 = auth._secret_key()
    assert k1 == k2
    assert db.secret_key_path().exists()
