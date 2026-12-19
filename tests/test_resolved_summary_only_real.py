"""An "ok" report for a finding that is not open must not appear in the "resolved automatically" summary; Alert sends such
reports every minute, and the phone used to get ten identical lines per ten minutes."""
import json
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import notifier, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
HOST = "summary-box"
TOKEN = "s" * 64
PLUGIN = "sentinel_alert_geoip_db"


class TestResolvedSummary(unittest.TestCase):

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
        state.register_new_agent(HOST, TOKEN)
        notifier._resolved_summary.clear()
        notifier._resolved_summary_timer = None

    def tearDown(self):
        t = notifier._resolved_summary_timer
        if t:
            t.cancel()
        notifier._resolved_summary.clear()
        notifier._resolved_summary_timer = None

    def _send(self, status):
        body = json.dumps({"hostname": HOST, "partial": True, "events": [
            {"plugin": PLUGIN, "target": "x", "status": status, "message": "updates pending" if status != "OK" else "none"}]})
        return self.client.post(PATH, data=body, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})

    def test_ok_without_an_open_finding_is_not_announced(self):
        for _ in range(3):
            self.assertEqual(self._send("OK").status_code, 200)
        self.assertEqual(notifier._resolved_summary, [])

    def test_a_real_resolution_is_announced_once(self):
        self.assertEqual(self._send("WARNING").status_code, 200)
        self.assertEqual(self._send("OK").status_code, 200)
        self.assertEqual(len(notifier._resolved_summary), 1)
        self.assertEqual(self._send("OK").status_code, 200)
        self.assertEqual(len(notifier._resolved_summary), 1)


if __name__ == "__main__":
    unittest.main()
