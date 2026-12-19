"""483: hardware wear trend from the agent's daily metric summaries."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import hw_trend, state

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _day(o):
    return (NOW - timedelta(days=o)).strftime("%Y-%m-%d")


class Findings(unittest.TestCase):
    def test_disk_fills_up(self):
        r = [("disk_used_pct:/home", _day(o), 80 + (10 - o) * 1.0, 80 + (10 - o) * 1.0) for o in range(10, -1, -1)]
        z = hw_trend.trend_findings(r, now=NOW)
        self.assertIn("disk_used_pct:/home", z)
        self.assertIn("full in about 10 days", z["disk_used_pct:/home"])

    def test_disk_slow_or_little_data(self):
        slow = [("disk_used_pct:/", _day(o), 50 + (10 - o) * 0.1, 50 + (10 - o) * 0.1) for o in range(10, -1, -1)]
        few = [("disk_used_pct:/x", _day(o), 90 + o, 90 + o) for o in (2, 1, 0)]
        self.assertEqual(hw_trend.trend_findings(slow + few, now=NOW), {})

    def test_counters_grow_within_7_days(self):
        r = [("smart_realloc:/dev/sda", _day(8), 4, 4), ("smart_realloc:/dev/sda", _day(0), 12, 12),
             ("edac_ce:mc0", _day(7), 5, 5), ("edac_ce:mc0", _day(0), 5, 5)]
        z = hw_trend.trend_findings(r, now=NOW)
        self.assertIn("grew from 4 to 12", z["smart_realloc:/dev/sda"])
        self.assertNotIn("edac_ce:mc0", z)

    def test_ssd_wear(self):
        r = [("smart_wear_used_pct:/dev/nvme0n1", _day(o), 90 + (30 - o) * 0.1, 90 + (30 - o) * 0.1) for o in range(30, -1, -1)]
        self.assertIn("end of rated life", hw_trend.trend_findings(r, now=NOW)["smart_wear_used_pct:/dev/nvme0n1"])

    def test_temperature_not_reported(self):
        r = [("temp_cpu", _day(o), 90.0, 90.0) for o in range(10, -1, -1)]
        self.assertEqual(hw_trend.trend_findings(r, now=NOW), {})


class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_daily_summary_and_issue_raise_and_clear(self):
        c = sqlite3.connect(self.tmp.name)
        hw_trend.record(c, "node1", {"smart_pending:/dev/sda": 1, "unrelated": 5}, den="2026-01-01")
        hw_trend.record(c, "node1", {"smart_pending:/dev/sda": 3}, den="2026-01-01")
        c.commit()
        self.assertEqual(c.execute("SELECT vmin, vmax, n, vlast FROM hw_daily").fetchall(), [(1.0, 3.0, 2, 3.0)])
        c.execute("DELETE FROM hw_daily")
        today = datetime.now(timezone.utc)
        for o, v in ((8, 2), (0, 9)):
            hw_trend.record(c, "node1", {"smart_pending:/dev/sda": v}, den=(today - timedelta(days=o)).strftime("%Y-%m-%d"))
        c.commit(); c.close()
        with mock.patch("sentinel.notifier.notify"):
            hw_trend.evaluate("node1", force=True)
            key = "HW_TREND|node1|smart_pending:/dev/sda"
            self.assertIn(key, {i["key"] for i in state.get_active_issues()})
            # forecast: Prediction channel, severity, texts in both languages
            p = state.get_problem(key)
            self.assertEqual(str(p.get("channel_type")).upper(), "PREDICTION")
            self.assertEqual(state.issue_severity(key), "high")
            from sentinel import finding_text, user_notify
            det = p.get("details") or {}
            det = det.get("details", det) if not det.get("code") else det
            self.assertIn("přibylo 7 čekajících sektorů", finding_text.text("", "cs", det.get("code"), det.get("params")))
            self.assertIn("7 pending sectors added", finding_text.text("", "en", det.get("code"), det.get("params")))
            s = user_notify._normalize({})
            self.assertTrue(user_notify.wants_digest(s, "admin", "prediction", "high", "node1", plugin="hw_trend"),
                            "predictions go to the daily digest by default")
            c = sqlite3.connect(self.tmp.name); c.execute("UPDATE hw_daily SET vmax=2, vlast=2"); c.commit(); c.close()
            hw_trend.evaluate("node1", force=True)
            self.assertNotIn(key, {i["key"] for i in state.get_active_issues()})


if __name__ == "__main__":
    unittest.main()
