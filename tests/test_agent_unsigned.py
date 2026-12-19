"""Machines that report without signing their requests (the token travels in the clear on every request) get a
self-check finding, so the move to signed requests can be finished machine by machine."""
from sentinel import agent_protocol, config, selfcheck, state


def _agents(monkeypatch, *rows):
    monkeypatch.setattr(state, "get_all_agents", lambda: [dict(hostname=h, category=c, approved=1) for h, c in rows])


def test_last_request_decides(monkeypatch):
    agent_protocol.reset()
    agent_protocol.note_signed("a", False)
    agent_protocol.note_signed("b", True)
    assert agent_protocol.unsigned_hosts() == ["a"]
    agent_protocol.note_signed("a", True)
    assert agent_protocol.unsigned_hosts() == []


def test_finding_lists_unsigned_machines(monkeypatch):
    agent_protocol.reset()
    monkeypatch.setattr(config, "AGENT_SIGNATURE_MODE", "verify", raising=False)
    _agents(monkeypatch, ("web-1", None), ("web-2", None))
    agent_protocol.note_signed("web-1", False)
    agent_protocol.note_signed("web-2", True)
    sev, text = selfcheck._agents_unsigned()
    assert sev == "low" and "web-1" in text and "web-2" not in text


def test_no_finding_when_signing_is_not_used_or_nobody_is_unsigned(monkeypatch):
    agent_protocol.reset()
    _agents(monkeypatch, ("web-1", None))
    agent_protocol.note_signed("web-1", False)
    monkeypatch.setattr(config, "AGENT_SIGNATURE_MODE", "off", raising=False)
    assert selfcheck._agents_unsigned() is None
    monkeypatch.setattr(config, "AGENT_SIGNATURE_MODE", "verify", raising=False)
    agent_protocol.note_signed("web-1", True)
    assert selfcheck._agents_unsigned() is None


def test_components_that_cannot_sign_and_deleted_machines_are_left_out(monkeypatch):
    agent_protocol.reset()
    monkeypatch.setattr(config, "AGENT_SIGNATURE_MODE", "verify", raising=False)
    _agents(monkeypatch, ("sentinel-alert", "alert"), ("sentinel-hw-x", "hw"))
    for h in ("sentinel-alert", "sentinel-hw-x", "gone"):
        agent_protocol.note_signed(h, False)
    assert selfcheck._agents_unsigned() is None


def test_a_refusal_for_a_wrong_clock_tells_the_server_time():
    # the agent that is hours off would otherwise never get in: it learns the time from the refusal
    import json
    import time
    from unittest.mock import patch
    from tests.test_routes import _create_test_app
    orig_db = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        state.register_new_agent("skew-box", "tok-skew" + "x" * 30)
        from sentinel import agent_signing
        body = json.dumps({"hostname": "skew-box", "events": []}).encode()
        header = agent_signing.sign("tok-skew" + "x" * 30, "POST", agent_protocol.INGEST_PATH, body, ts=int(time.time()) - 4000)
        with patch("threading.Thread"):
            r = app.test_client().post(agent_protocol.INGEST_PATH, data=body, content_type="application/json",
                                       headers={"X-Sentinel-Signature": header})
        assert r.status_code == 401
        j = r.get_json()
        assert j["reason"] == "skew" and abs(j["server_time"] - time.time()) < 5
    finally:
        import os
        state.DB_FILE = orig_db
        os.unlink(tmp)
