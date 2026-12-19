"""Sensor predictions from metric_daily — kinds and groups from config rules.

Result keys (co_nastane, co_se_meni, ...) are the API response fields and the
texts asserted are Czech UI output, so both stay as they are."""
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import config, metrics_daily, predictions

NOW = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
RULES = [{"match": r"^Tank level", "kind": "drop_bad"},
            {"match": r"pressure", "kind": "drop_bad"},
            {"match": r"^Room temp", "kind": "rise_bad", "unit": "°C", "change_abs": 2},
            {"match": r"outdoor", "kind": "ignore"}]
GROUPS = [{"match": r"loop (L\d)", "label": "loop {0}"}]


def _db(rows):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE metric_daily (category TEXT, metric TEXT, day TEXT, vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL, PRIMARY KEY (category, metric, day))")
    c.execute("CREATE TABLE agents (hostname TEXT)")
    for cat, metric, values in rows:
        for i, v in enumerate(values):
            day = (NOW.date() - timedelta(days=len(values) - 1 - i)).strftime("%Y-%m-%d")
            c.execute("INSERT INTO metric_daily VALUES (?,?,?,?,?,?,1,?)", (cat, metric, day, v, v, v, v))
    return c


class TestSensorPredictions(unittest.TestCase):
    def setUp(self):
        self.p = [mock.patch.object(config, "METRIC_KINDS", RULES), mock.patch.object(config, "METRIC_GROUPS", GROUPS)]
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()

    def test_falling_level_leaves_range(self):
        c = _db([("plant", "Tank level loop L1", [30 - 0.25 * i for i in range(21)])])
        p = predictions.sensor_overview(c, now=NOW)["co_nastane"][0]
        self.assertEqual((p["host"], p["kind"], p["severity"], p["days"]), ("loop L1", "drop_bad", "high", 0))
        self.assertIn("mimo běžný rozsah", p["text"])

    def test_stable_sensor_nothing(self):
        c = _db([("plant", "Static pressure loop L2", [24 + (0.1 if i % 2 else -0.1) for i in range(21)])])
        r = predictions.sensor_overview(c, now=NOW)
        self.assertEqual((r["co_nastane"], r["co_se_meni"], r["stabilni"]), ([], [], 1))

    def test_little_history_no_guessing(self):
        c = _db([("plant", "Tank level loop L3", [30 - i for i in range(10)])])
        self.assertEqual(predictions.sensor_overview(c, now=NOW)["co_nastane"], [])

    def test_zero_and_ignored(self):
        c = _db([("plant", "Static pressure loop L4", [0.0] * 21), ("env", "outdoor temp", [5 + i for i in range(21)])])
        r = predictions.sensor_overview(c, now=NOW)
        self.assertEqual((r["co_nastane"], r["co_se_meni"], r["metrik"]), ([], [], 0))

    def test_without_rule_only_change(self):
        c = _db([("power", "Feed A load", [90] * 7 + [70] * 7)])
        r = predictions.sensor_overview(c, now=NOW)
        self.assertEqual(r["co_nastane"], [])
        z = r["co_se_meni"][0]
        self.assertEqual((z["delta"], z["host"]), (-20.0, "power"))
        self.assertIn("proti minulému týdnu: 90 → 70", z["text"])

    def test_frozen_not_reported(self):
        c = _db([])
        for day, vmin, vmax, avg, n in (("2026-12-28", 0, 4514, 537.5, 21), ("2026-12-29", 4514, 4514, 4514, 8), ("2026-12-30", 4514, 4514, 4514, 6)):
            c.execute("INSERT INTO metric_daily VALUES ('plant','Unit 9 load',?,?,?,?,?,?)", (day, vmin, vmax, avg * n, n, avg))
        r = predictions.sensor_overview(c, now=NOW)
        self.assertEqual((r["co_se_meni"], r["metrik"]), ([], 0))

    def test_summaries_without_agents_and_bad_readings(self):
        c = _db([])
        c.execute("INSERT INTO agents VALUES ('node1')")
        metrics_daily._agent_cache["ts"] = 0
        metrics_daily.record(c, [("2026-12-30T10:00:00", "node1", "temp_cpu", 50),
                                   ("2026-12-30T10:00:00", "plant", "Room temp A", 20),
                                   ("2026-12-30T10:05:00", "plant", "Room temp A", 22),
                                   ("2026-12-30T10:05:00", "power", "Feed B volts", 42949673.0)])
        self.assertEqual(c.execute("SELECT category, metric, vmin, vmax, n FROM metric_daily").fetchall(),
                         [("plant", "Room temp A", 20.0, 22.0, 2)])

    def test_group_from_rule(self):
        self.assertEqual(predictions.metric_group("plant", "Return temp loop L2 sensor 4"), "loop L2")
        self.assertEqual(predictions.metric_group("power", "Feed A load"), "power")


if __name__ == "__main__":
    unittest.main()
