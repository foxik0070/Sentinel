"""#recurring = the finding reappears, not that the agent keeps confirming it.

Before: occurrence_count >= 3 in 24 h -> tag + severity high. Confirmations come
every minute, so every ongoing finding was "recurring" and high after 3 minutes
(in production 180 of 180 active, actually recurring 2)."""
import os
import sqlite3
import tempfile
import threading
import unittest

from sentinel import state, state_issues


def _data(msg="Disk / is full"):
    return {"status": "active", "channel_type": "maintenance", "host": "h1",
            "plugin_name": "agent_storage_capacity_monitor", "last_line": msg}


class TestRecurrence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        state_issues._invalidate_ignored()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def _sql(self, q, *a):
        c = sqlite3.connect(self.tmp.name)
        try:
            r = c.execute(q, a).fetchall(); c.commit(); return r
        finally:
            c.close()

    def _tags(self, k):
        return [r[0] for r in self._sql("SELECT tag FROM issue_tags WHERE problem_key=?", k)]

    def test_confirming_is_not_recurring(self):
        for _ in range(6):
            state.save_problem("K|h1|disk", _data())
        self.assertEqual(self._tags("K|h1|disk"), [])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0])

    def test_third_occurrence_in_a_day_is_recurring(self):
        for _ in range(2):
            state.save_problem("K|h1|disk", _data())
            state.resolve_problem("K|h1|disk", reason="test")
        state.save_problem("K|h1|disk", _data())
        self.assertEqual(self._tags("K|h1|disk"), ["recurring"])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0],
                          "recurrence does not change severity")

    def test_migration_cleans_false_ones(self):
        state.save_problem("K|h1|disk", _data())
        self._sql("UPDATE problems SET severity='high' WHERE key='K|h1|disk'")
        self._sql("INSERT INTO issue_tags (problem_key, tag, created_by) VALUES ('K|h1|disk','recurring','system')")
        state.save_problem("K|h2|x", _data())
        self._sql("UPDATE problems SET severity='high' WHERE key='K|h2|x'")   # high from another source
        state._local = threading.local(); state.init_db()
        self.assertEqual(self._tags("K|h1|disk"), [])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0])
        self.assertEqual(self._sql("SELECT severity FROM problems WHERE key='K|h2|x'")[0][0], "high")


if __name__ == "__main__":
    unittest.main()


class TestDurationAndHost(unittest.TestCase):
    def test_duration_badge(self):
        from datetime import datetime, timedelta, timezone
        from sentinel.routes.issues import _duration_badge
        now = datetime.now(timezone.utc)
        self.assertEqual(_duration_badge((now - timedelta(minutes=20)).isoformat()), "")
        self.assertIn("trvá 5 h", _duration_badge((now - timedelta(hours=5, minutes=10)).isoformat()))
        self.assertIn("trvá 16 dní", _duration_badge((now - timedelta(days=16, hours=3)).isoformat()))
        self.assertEqual(_duration_badge("nonsense"), "")

    def test_temperature_host_migration(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); tmp.close()
        orig = state.DB_FILE; state.DB_FILE = tmp.name
        try:
            state._local = threading.local(); state.init_db()
            c = sqlite3.connect(tmp.name)
            c.execute("INSERT INTO problems (key, status, host, last_line) VALUES "
                      "('TELEMETRY_ANOMALY|Hardware|temp.host1','active','Hardware','x')")
            c.commit(); c.close()
            state._local = threading.local(); state.init_db()
            c = sqlite3.connect(tmp.name)
            self.assertEqual(c.execute("SELECT host FROM problems").fetchone()[0], "host1")
            c.close()
        finally:
            state.DB_FILE = orig; os.unlink(tmp.name)
