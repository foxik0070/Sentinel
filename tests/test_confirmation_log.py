"""Repeated confirmation of the same finding by an agent is not logged at INFO.

The agent confirms an active finding every cycle; previously every confirmation
produced an INFO line (tens of thousands a day in production)."""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state  # noqa: E402
from sentinel.routes import agents as agents_routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestLogConfirmation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.c = cls.app.test_client()
        state.register_new_agent("log-host", "t" * 40)

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _send(self, status, msg):
        ev = {"plugin": "agent_storage_capacity_monitor", "target": "/", "status": status, "message": msg}
        with patch("sentinel.utils.security.check_rate_limit", return_value=True), \
             patch.object(agents_routes.logger, "info") as info, \
             patch.object(agents_routes.logger, "debug") as debug:
            r = self.c.post("/api/v1/agent/ingest", json={"hostname": "log-host", "events": [ev]},
                            headers={"Authorization": "Bearer " + "t" * 40})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        f = lambda m: any("reports ISSUE" in str(c) for c in m.call_args_list)
        return f(info), f(debug)

    def test_info_only_on_change(self):
        self.assertEqual(self._send("WARNING", "Disk 86 %"), (True, False))
        self.assertEqual(self._send("WARNING", "Disk 86 %"), (False, True), "confirmation without change")
        self.assertEqual(self._send("WARNING", "Disk 91 %"), (True, False), "message changed")
        self._send("OK", "ok")
        self.assertEqual(self._send("WARNING", "Disk 91 %"), (True, False), "new occurrence after OK")


if __name__ == "__main__":
    unittest.main()
