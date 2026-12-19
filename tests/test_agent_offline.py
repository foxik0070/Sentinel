"""An agent that stopped reporting raises a finding; an announced stop is told apart.

Until now only the state switched to OFFLINE — without a finding and without a
notification. The stored finding text is Czech (translated for display by the
finding_text catalogue), so the assertions on it stay Czech.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, finding_text  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

KEY = "AGENT|web-01|agent_offline"


class TestAgentOffline(unittest.TestCase):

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
        self.token = "t" * 64
        state.register_new_agent("web-01", self.token)
        if state.get_problem(KEY):
            state.mark_resolved(KEY)

    def _ingest(self, payload):
        payload = {"hostname": "web-01", "events": [], **payload}
        with patch("threading.Thread"):  # do not start notifications in the test
            return self.client.post("/api/v1/agent/ingest", json=payload,
                                    headers={"Authorization": f"Bearer {self.token}"})

    def test_vanished_without_goodbye(self):
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00")
        p = state.get_problem(KEY)
        self.assertIsNotNone(p)
        self.assertIn("bez rozloučení", p.get("last_line") or "")

    def test_announced_stop_and_return(self):
        r = self._ingest({"stopping": {"reason": "systemctl stop"}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        conn = state._get_conn()
        stopped, reason = conn.execute(
            "SELECT stopped_at, stop_reason FROM agents WHERE hostname='web-01'").fetchone()
        conn.close()
        self.assertTrue(stopped)
        self.assertEqual(reason, "systemctl stop")
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00", stopped, reason)
        self.assertIn("byl zastaven", state.get_problem(KEY).get("last_line"))
        # the agent returns -> the finding is resolved and the stop record disappears
        self._ingest({})
        p = state.get_problem(KEY)
        self.assertTrue(p is None or p.get("status") not in ("active", "validating", "acknowledged"))
        conn = state._get_conn()
        self.assertIsNone(conn.execute(
            "SELECT stopped_at FROM agents WHERE hostname='web-01'").fetchone()[0])
        conn.close()

    def test_partial_report_does_not_close_findings(self):
        tok = "a" * 64
        state.register_new_agent("sentinel-alert-t", tok, category="alert")
        key = "AGENT|sentinel-alert-t|fail2ban"
        with patch("threading.Thread"):
            for _ in range(2):
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "fail2ban", "status": "WARNING", "message": "ban 192.0.2.9"}]})
            for _ in range(4):  # heartbeats without findings
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "sentinel_alert", "status": "OK", "message": "heartbeat"}]})
        p = state.get_problem(key)
        self.assertIsNotNone(p)
        self.assertIn(p.get("status"), ("active", "validating", "acknowledged"))

    def test_gzip_body(self):
        import gzip, json as _j
        body = gzip.compress(_j.dumps({"hostname": "web-01", "events": []}).encode())
        with patch("threading.Thread"):
            r = self.client.post("/api/v1/agent/ingest", data=body,
                                 headers={"Authorization": f"Bearer {self.token}",
                                          "Content-Type": "application/json",
                                          "Content-Encoding": "gzip"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def test_texts_cs_en(self):
        p = {"host": "web-01", "since": "2026-12-07 10:00", "stopped": True, "reason": "systemctl stop"}
        self.assertIn("byl zastaven", finding_text.text("", "cs", code="agent_offline", params=p))
        self.assertIn("was stopped", finding_text.text("", "en", code="agent_offline", params=p))
        self.assertEqual(finding_text.detector_name("agent_offline", "en"), "Agent not reporting")


if __name__ == "__main__":
    unittest.main()
