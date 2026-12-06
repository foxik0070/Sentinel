"""Predikce a trendy z hw_daily."""
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import predikce

TED = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def _db(rady):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE hw_daily (host TEXT, metric TEXT, day TEXT, vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL)")
    for host, metric, hodnoty in rady:
        for i, v in enumerate(hodnoty):
            den = (TED.date() - timedelta(days=len(hodnoty) - 1 - i)).strftime("%Y-%m-%d")
            c.execute("INSERT INTO hw_daily (host, metric, day, vmax) VALUES (?,?,?,?)", (host, metric, den, v))
    return c


class TestPredikce(unittest.TestCase):
    def test_disk_plny_za_dny(self):
        c = _db([("mc", "disk_used_pct:/", [80 + i for i in range(10)])])   # +1 %/den, ted 89 %
        r = predikce.prehled(c, ted=TED)
        p = r["co_nastane"][0]
        self.assertEqual((p["kind"], p["days"], p["severity"], p["confidence"]), ("full", 11, "medium", "medium"))
        self.assertEqual(p["text"], "Disk / na mc bude plný za ~11 dní (teď 89 %, +1 % denně)")
        self.assertEqual(r["stabilni"], 0)

    def test_horizont_filtruje(self):
        c = _db([("mc", "disk_used_pct:/", [50 + 0.2 * i for i in range(10)])])   # ~244 dni
        self.assertEqual(predikce.prehled(c, ted=TED, horizont=30)["co_nastane"], [])
        self.assertEqual(len(predikce.prehled(c, ted=TED, horizont=365)["co_nastane"]), 1)

    def test_malo_dat_nehada(self):
        c = _db([("mc", "disk_used_pct:/", [80, 85])])
        self.assertEqual(predikce.prehled(c, ted=TED)["co_nastane"], [])

    def test_pribyvajici_sektory(self):
        c = _db([("px", "smart_realloc:sda", [5, 5, 6, 8, 8, 8, 8, 8])])
        p = predikce.prehled(c, ted=TED)["co_nastane"][0]
        self.assertEqual(p["severity"], "high")
        self.assertIn("přibylo 3 přemapovaných sektorů", p["text"])

    def test_co_se_meni_a_stabilni(self):
        c = _db([("px", "temp_cpu", [55] * 7 + [63] * 7), ("rpi", "temp_cpu", [50] * 14)])
        r = predikce.prehled(c, ted=TED)
        self.assertEqual(len(r["co_se_meni"]), 1)
        z = r["co_se_meni"][0]
        self.assertEqual((z["host"], z["delta"]), ("px", 8.0))
        self.assertIn("proti minulému týdnu: 55 °C → 63 °C (+8 °C)", z["text"])
        self.assertEqual(r["stabilni"], 1)

    def test_detail_s_projekci(self):
        c = _db([("mc", "disk_used_pct:/", [80 + i for i in range(10)])])
        d = predikce.detail_stroje(c, "mc", dni=30, ted=TED)
        m = d["metrics"][0]
        self.assertEqual(len(m["series"]), 10)
        self.assertEqual(m["projection"][0], ["2026-12-20", 89.0])
        self.assertEqual(m["projection"][-1][1], 100.0)


if __name__ == "__main__":
    unittest.main()
