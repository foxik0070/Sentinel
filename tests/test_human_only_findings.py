"""A critical brute-force ban finding is closed only by a person: not by the agent's OK, the stale clock or the recheck pass."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import issue_lifecycle, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
PLUGIN = "agent_security_auth_ban"


class TestHumanOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.host, self.token = "ban-host-01", "b" * 64
        state.register_new_agent(self.host, self.token)
        self.key = f"AGENT|{self.host}|{PLUGIN}"
        if state.get_problem(self.key):
            state.mark_resolved(self.key)

    def _send(self, status, msg):
        with patch("sentinel.notifier.notify"), patch.object(state, "mark_security_cleared", wraps=state.mark_security_cleared):
            r = self.client.post(PATH, json={"hostname": self.host, "events": [
                dict({"plugin": PLUGIN, "target": "blocked", "status": status, "message": msg}, **({"severity": "critical"} if status == "CRITICAL" else {}))]}, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def _row(self):
        c = state._get_conn()
        try:
            return c.execute("SELECT status, severity, channel_type, cleared_at, last_seen FROM problems WHERE key=?", (self.key,)).fetchone()
        finally:
            c.close()

    def test_critical_in_the_security_channel_and_it_survives_ok_stale_clock_and_recheck(self):
        self._send("CRITICAL", "Blocked after repeated failed logins (1 in the last 24 h): 203.0.113.5. A person must review and close this.")
        st, sev, ch, cleared, _ = self._row()
        self.assertEqual((st, ch.lower()), ("active", "security"))
        import base64
        from sentinel import config
        h = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        items = self.client.get("/api/v1/issues?limit=500", headers=h).get_json()
        items = items.get("issues", items) if isinstance(items, dict) else items
        mine = [i for i in items if i.get("key") == self.key]
        self.assertEqual([i.get("db_severity") for i in mine], ["critical"])   # the severity the interface and the notifications use
        self._send("OK", "No source was blocked for repeated failed logins in the last 24 h.")
        st, sev, ch, cleared, _ = self._row()
        self.assertEqual(st, "active")                                  # the agent's OK does not close it
        self.assertTrue(cleared)                                        # it only records that it stopped being visible
        old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        c = state._get_conn()
        try:
            c.execute("UPDATE problems SET last_seen=? WHERE key=?", (old, self.key)); c.commit()
        finally:
            c.close()
        state.resolve_stale_problems()                                  # the 48 h clock for critical
        self.assertIsNotNone(self._row())
        issue_lifecycle.auto_recheck_pass(0)
        self.assertEqual(self._row()[0], "active")

    def test_a_person_can_close_it(self):
        self._send("CRITICAL", "Blocked after repeated failed logins (1 in the last 24 h): 203.0.113.5. A person must review and close this.")
        state.mark_resolved(self.key, reason="manual", resolved_by="someone")
        self.assertIsNone(self._row())

    def test_other_critical_findings_still_expire(self):
        from sentinel import state_issues
        self.assertTrue(state_issues.is_human_only(self.key, "critical"))
        self.assertFalse(state_issues.is_human_only("AGENT|h|agent_disk", "critical"))
        self.assertFalse(state_issues.is_human_only("AGENT|h|agent_security_auth_ban_failed"))


if __name__ == "__main__":
    unittest.main()
