"""
Tests de security.py - contrôle d'accès à l'API (piste d'amélioration §1).
"""

import importlib

import pytest
from fastapi import HTTPException


def _reload_security(monkeypatch, api_key=""):
    monkeypatch.setenv("SDIFR_API_KEY", api_key)
    import security
    importlib.reload(security)
    return security


class TestAuthDisabledByDefault:
    def test_no_api_key_means_auth_not_required(self, monkeypatch):
        monkeypatch.delenv("SDIFR_API_KEY", raising=False)
        import security
        importlib.reload(security)
        assert security.AUTH_REQUIRED is False

    def test_require_session_never_raises_when_disabled(self, monkeypatch):
        monkeypatch.delenv("SDIFR_API_KEY", raising=False)
        import security
        importlib.reload(security)

        class FakeRequest:
            cookies = {}

        security.require_session(FakeRequest())  # ne doit pas lever


class TestAuthEnabled:
    def test_login_with_wrong_key_is_rejected(self, monkeypatch):
        security = _reload_security(monkeypatch, api_key="s3cret")

        class FakeResponse:
            def set_cookie(self, **kwargs):
                pass

        with pytest.raises(HTTPException) as exc_info:
            security.create_session("wrong-key", FakeResponse())
        assert exc_info.value.status_code == 401

    def test_login_with_correct_key_sets_cookie(self, monkeypatch):
        security = _reload_security(monkeypatch, api_key="s3cret")
        cookies_set = {}

        class FakeResponse:
            def set_cookie(self, key, value, **kwargs):
                cookies_set[key] = value

        result = security.create_session("s3cret", FakeResponse())
        assert result["ok"] is True
        assert security.SESSION_COOKIE_NAME in cookies_set

    def test_valid_session_token_passes_require_session(self, monkeypatch):
        security = _reload_security(monkeypatch, api_key="s3cret")
        cookies_set = {}

        class FakeResponse:
            def set_cookie(self, key, value, **kwargs):
                cookies_set[key] = value

        security.create_session("s3cret", FakeResponse())

        class FakeRequest:
            cookies = cookies_set

        security.require_session(FakeRequest())  # ne doit pas lever

    def test_missing_session_is_rejected(self, monkeypatch):
        security = _reload_security(monkeypatch, api_key="s3cret")

        class FakeRequest:
            cookies = {}

        with pytest.raises(HTTPException) as exc_info:
            security.require_session(FakeRequest())
        assert exc_info.value.status_code == 401

    def test_tampered_token_is_rejected(self, monkeypatch):
        security = _reload_security(monkeypatch, api_key="s3cret")

        class FakeRequest:
            cookies = {security.SESSION_COOKIE_NAME: "9999999999.deadbeef"}

        with pytest.raises(HTTPException):
            security.require_session(FakeRequest())
