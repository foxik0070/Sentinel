"""The agent is the primary source: a duplicate collector finding is not raised for a machine with an agent."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import state, state_issues


class TestAgentDuplicates(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        state_issues._invalidate_ignored()
        state_issues._agent_alive_cache.update(ts=0.0, hosty=set())

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)
        state_issues._agent_alive_cache.update(ts=0.0, hosty=set())

    def _agent(self, host, minutes_ago):
        c = sqlite3.connect(self.tmp.name)
        ls = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()
        c.execute("INSERT INTO agents (hostname, token, last_seen, status) VALUES (?,?,?,'ONLINE')", (host, "t" + host, ls))
        c.commit(); c.close()
        state_issues._agent_alive_cache.update(ts=0.0)

    def _restart(self, host):
        return state.save_problem("AUDIT|%s|reboot" % host, {"status": "active", "channel_type": "infra",
            "host": host, "plugin_name": "audit_detector", "last_line": "System reboot required."})

    def test_machine_with_agent_no_duplicate(self):
        self._agent("hv02", 2)
        self.assertFalse(self._restart("hv02"))
        self.assertIsNone(state.get_problem("AUDIT|hv02|reboot"))

    def test_machine_without_agent_reports(self):
        self.assertTrue(self._restart("nas"))

    def test_silent_agent_collector_takes_over(self):
        self._agent("hv02", 120)
        self.assertTrue(self._restart("hv02"))

    def test_existing_duplicate_is_resolved(self):
        self.assertTrue(self._restart("hv02"))
        self._agent("hv02", 1)
        self._restart("hv02")
        self.assertIsNone(state.get_problem("AUDIT|hv02|reboot"))

    def test_other_detectors_unaffected(self):
        self._agent("hv02", 1)
        self.assertTrue(state.save_problem("SYS|hv02|x", {"status": "active", "channel_type": "infra",
            "host": "hv02", "plugin_name": "system_detector", "last_line": "kernel: error"}))


if __name__ == "__main__":
    unittest.main()


class TestDuplicateCleanup(TestAgentDuplicates):
    def test_hourly_cleanup_resolves_existing(self):
        self.assertTrue(self._restart("hv02"))
        self.assertTrue(self._restart("nas"))
        self._agent("hv02", 1)
        self.assertEqual(state.resolve_agent_duplicates(), 1)
        self.assertIsNone(state.get_problem("AUDIT|hv02|reboot"))
        self.assertIsNotNone(state.get_problem("AUDIT|nas|reboot"))
