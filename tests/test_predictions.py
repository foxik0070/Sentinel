"""Predictions and trends from hw_daily."""
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import predictions

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def _db(rows):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE hw_daily (host TEXT, metric TEXT, day TEXT, vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL)")
    for host, metric, values in rows:
        for i, v in enumerate(values):
            day = (NOW.date() - timedelta(days=len(values) - 1 - i)).strftime("%Y-%m-%d")
            c.execute("INSERT INTO hw_daily (host, metric, day, vmax) VALUES (?,?,?,?)", (host, metric, day, v))
    return c


class TestPredictions(unittest.TestCase):
    def test_disk_full_in_days(self):
        c = _db([("mc", "disk_used_pct:/", [80 + i for i in range(10)])])   # +1 %/day, now 89 %
        r = predictions.overview(c, now=NOW)
        p = r["co_nastane"][0]
        self.assertEqual((p["kind"], p["days"], p["severity"], p["confidence"]), ("full", 11, "medium", "medium"))
        self.assertEqual(p["text"], "Disk / na mc bude plný za ~11 dní (teď 89 %, +1 % denně)")
        self.assertEqual(r["stabilni"], 0)

    def test_horizon_filters(self):
        c = _db([("mc", "disk_used_pct:/", [50 + 0.2 * i for i in range(10)])])   # ~244 days
        self.assertEqual(predictions.overview(c, now=NOW, horizon=30)["co_nastane"], [])
        self.assertEqual(len(predictions.overview(c, now=NOW, horizon=365)["co_nastane"]), 1)

    def test_too_little_data_no_guess(self):
        c = _db([("mc", "disk_used_pct:/", [80, 85])])
        self.assertEqual(predictions.overview(c, now=NOW)["co_nastane"], [])

    def test_growing_sectors(self):
        c = _db([("px", "smart_realloc:sda", [5, 5, 6, 8, 8, 8, 8, 8])])
        p = predictions.overview(c, now=NOW)["co_nastane"][0]
        self.assertEqual(p["severity"], "high")
        self.assertIn("přibylo 3 přemapovaných sektorů", p["text"])

    def test_changing_and_stable(self):
        c = _db([("px", "temp_cpu", [55] * 7 + [63] * 7), ("rpi", "temp_cpu", [50] * 14)])
        r = predictions.overview(c, now=NOW)
        self.assertEqual(len(r["co_se_meni"]), 1)
        z = r["co_se_meni"][0]
        self.assertEqual((z["host"], z["delta"]), ("px", 8.0))
        self.assertIn("proti minulému týdnu: 55 °C → 63 °C (+8 °C)", z["text"])
        self.assertEqual(r["stabilni"], 1)

    def test_detail_with_projection(self):
        c = _db([("mc", "disk_used_pct:/", [80 + i for i in range(10)])])
        d = predictions.host_detail(c, "mc", days=30, now=NOW)
        m = d["metrics"][0]
        self.assertEqual(len(m["series"]), 10)
        self.assertEqual(m["projection"][0], ["2026-12-20", 89.0])
        self.assertEqual(m["projection"][-1][1], 100.0)


if __name__ == "__main__":
    unittest.main()
