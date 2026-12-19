"""Hardening from the security audit: no built-in master key, constant-time key check,
Secure cookie only over HTTPS, HSTS only when asked for."""
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHAT = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "sentinel").glob("chat_*.py")))


def test_no_builtin_master_key_and_constant_time_compare():
    # A default value here would be a known key that grants superadmin.
    assert "sentinel_secret_token_2026" not in CHAT
    assert "getattr(config, 'CLIENT_API_KEY', '')" in CHAT
    assert "hmac.compare_digest(" in CHAT
    assert not re.search(r"api_key\s*==\s*secure_token", CHAT)


@pytest.fixture
def app():
    from flask import Flask
    from sentinel import auth
    a = Flask(__name__)
    a.secret_key = "t"
    auth.apply_cookie_policy(a)

    @a.route("/login")
    def _login():
        from flask import session
        session["user"] = "x"
        return "ok"
    return a


def _cookie(resp):
    return resp.headers.get("Set-Cookie", "")


def test_cookie_plain_http_is_not_secure(app):
    r = app.test_client().get("/login", base_url="http://example.com")
    assert "Secure" not in _cookie(r) and "HttpOnly" in _cookie(r) and "SameSite=Lax" in _cookie(r)


def test_cookie_https_is_secure(app):
    r = app.test_client().get("/login", base_url="https://example.com")
    assert "Secure" in _cookie(r)


def test_forwarded_proto_is_believed_only_from_a_trusted_proxy(app):
    h = {"X-Forwarded-Proto": "https", "X-Real-IP": "203.0.113.9"}
    # from loopback (a trusted proxy by default): the proxy terminated TLS
    r = app.test_client().get("/login", base_url="http://example.com", headers=h, environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
    assert "Secure" in _cookie(r)
    # from anyone else the header is just a claim
    r = app.test_client().get("/login", base_url="http://example.com", headers=h, environ_overrides={"REMOTE_ADDR": "198.51.100.4"})
    assert "Secure" not in _cookie(r)


def test_hsts_is_opt_in():
    from sentinel import config
    assert config.HSTS_SECONDS == 0
    assert "Strict-Transport-Security" in CHAT and "HSTS_SECONDS" in CHAT
