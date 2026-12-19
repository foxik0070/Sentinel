"""GET /api/v1/status: a compact summary of numbers only (no machine names, no finding texts) for dashboards."""
import base64
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, state, status_summary  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


def _issues(monkeypatch, rows):
    monkeypatch.setattr(state, "get_active_issues", lambda *a, **k: rows)


def _agents(monkeypatch, rows):
    monkeypatch.setattr(state, "get_all_agents", lambda: rows)


def test_counts_by_severity(monkeypatch):
    _issues(monkeypatch, [{"key": "a", "severity": "high"}, {"key": "b", "severity": "high"}, {"key": "c", "severity": "low"},
                          {"key": "d", "severity": ""}, {"key": "e"}])
    _agents(monkeypatch, [])
    s = status_summary.summary(ignored=set(), see_root=True, allow=None)
    assert s["findings"] == {"total": 5, "critical": 0, "high": 2, "medium": 0, "low": 1, "info": 0, "unknown": 2}


def test_ignored_and_root_channel_are_left_out(monkeypatch):
    _issues(monkeypatch, [{"key": "a", "severity": "high"}, {"key": "b", "severity": "high"},
                          {"key": "c", "severity": "high", "channel_type": "ROOT"}])
    _agents(monkeypatch, [])
    assert status_summary.summary(ignored={"a"}, see_root=False, allow=None)["findings"]["high"] == 1
    assert status_summary.summary(ignored={"a"}, see_root=True, allow=None)["findings"]["high"] == 2


def test_machines_online_offline_and_the_scope(monkeypatch):
    _issues(monkeypatch, [])
    _agents(monkeypatch, [{"hostname": "m1", "status": "ONLINE"}, {"hostname": "m2", "status": "OFFLINE"},
                          {"hostname": "m3", "status": "OFFLINE", "ignore_offline": 1}, {"hostname": "x9", "status": "ONLINE"}])
    s = status_summary.summary(ignored=set(), see_root=True, allow=None)
    assert s["machines"] == {"total": 4, "online": 2, "offline": 1}              # an ignored-offline machine is neither
    s = status_summary.summary(ignored=set(), see_root=True, allow=lambda h: h.startswith("m"))
    assert s["machines"] == {"total": 3, "online": 1, "offline": 1}


def test_nothing_that_names_a_machine_or_a_finding(monkeypatch):
    _issues(monkeypatch, [{"key": "SECRET-KEY", "severity": "high", "host": "secret-host", "last_line": "secret text"}])
    _agents(monkeypatch, [{"hostname": "secret-host", "status": "ONLINE"}])
    blob = json.dumps(status_summary.summary(ignored=set(), see_root=True, allow=None))
    assert "secret" not in blob.lower() and "SECRET" not in blob


class TestEndpoint:
    @classmethod
    def setup_class(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        cls.k_read = state.create_api_key("st-read", "read", None, "tester")
        cls.k_scoped = state.create_api_key("st-scoped", "read", None, "tester", hosts=["only-this-host"])

    @classmethod
    def teardown_class(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def _basic(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def test_a_read_key_gets_the_summary(self):
        r = self.client.get("/api/v1/status", headers={"X-API-Key": self.k_read})
        assert r.status_code == 200
        d = r.get_json()
        assert set(d) >= {"version", "time", "findings", "machines"}
        assert d["version"] == config.VERSION

    def test_no_credentials_no_summary(self):
        assert self.client.get("/api/v1/status").status_code in (401, 302)

    def test_a_person_can_read_it_too(self):
        assert self.client.get("/api/v1/status", headers=self._basic()).status_code == 200
