"""Opakovane potvrzeni stejneho nalezu agentem nejde do logu na INFO.

Agent aktivni nalez potvrzuje kazdy cyklus; driv kazde potvrzeni udelalo
INFO radek (na produkci desitky tisic denne)."""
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


class TestLogPotvrzeni(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.c = cls.app.test_client()
        state.register_new_agent("log-stroj", "t" * 40)

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _posli(self, status, msg):
        ev = {"plugin": "agent_storage_capacity_monitor", "target": "/", "status": status, "message": msg}
        with patch("sentinel.utils.security.check_rate_limit", return_value=True), \
             patch.object(agents_routes.logger, "info") as info, \
             patch.object(agents_routes.logger, "debug") as debug:
            r = self.c.post("/api/v1/agent/ingest", json={"hostname": "log-stroj", "events": [ev]},
                            headers={"Authorization": "Bearer " + "t" * 40})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        f = lambda m: any("hlásí ISSUE" in str(c) for c in m.call_args_list)
        return f(info), f(debug)

    def test_info_jen_pri_zmene(self):
        self.assertEqual(self._posli("WARNING", "Disk 86 %"), (True, False))
        self.assertEqual(self._posli("WARNING", "Disk 86 %"), (False, True), "potvrzeni beze zmeny")
        self.assertEqual(self._posli("WARNING", "Disk 91 %"), (True, False), "zmena zpravy")
        self._posli("OK", "ok")
        self.assertEqual(self._posli("WARNING", "Disk 91 %"), (True, False), "novy vyskyt po OK")


if __name__ == "__main__":
    unittest.main()
