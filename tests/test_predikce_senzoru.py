"""Predikce senzoru z metric_daily — druhy a skupiny z pravidel v configu."""
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import config, metriky_den, predikce

TED = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
PRAVIDLA = [{"match": r"^Tank level", "kind": "drop_bad"},
            {"match": r"pressure", "kind": "drop_bad"},
            {"match": r"^Room temp", "kind": "rise_bad", "unit": "°C", "change_abs": 2},
            {"match": r"outdoor", "kind": "ignore"}]
SKUPINY = [{"match": r"loop (L\d)", "label": "loop {0}"}]


def _db(rady):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE metric_daily (category TEXT, metric TEXT, day TEXT, vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL, PRIMARY KEY (category, metric, day))")
    c.execute("CREATE TABLE agents (hostname TEXT)")
    for cat, metric, hodnoty in rady:
        for i, v in enumerate(hodnoty):
            den = (TED.date() - timedelta(days=len(hodnoty) - 1 - i)).strftime("%Y-%m-%d")
            c.execute("INSERT INTO metric_daily VALUES (?,?,?,?,?,?,1,?)", (cat, metric, den, v, v, v, v))
    return c


class TestPredikceSenzoru(unittest.TestCase):
    def setUp(self):
        self.p = [mock.patch.object(config, "METRIC_KINDS", PRAVIDLA), mock.patch.object(config, "METRIC_GROUPS", SKUPINY)]
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()

    def test_klesajici_hladina_opusti_rozsah(self):
        c = _db([("plant", "Tank level loop L1", [30 - 0.25 * i for i in range(21)])])
        p = predikce.prehled_senzoru(c, ted=TED)["co_nastane"][0]
        self.assertEqual((p["host"], p["kind"], p["severity"], p["days"]), ("loop L1", "drop_bad", "high", 0))
        self.assertIn("mimo běžný rozsah", p["text"])

    def test_stabilni_cidlo_nic(self):
        c = _db([("plant", "Static pressure loop L2", [24 + (0.1 if i % 2 else -0.1) for i in range(21)])])
        r = predikce.prehled_senzoru(c, ted=TED)
        self.assertEqual((r["co_nastane"], r["co_se_meni"], r["stabilni"]), ([], [], 1))

    def test_malo_historie_nehada(self):
        c = _db([("plant", "Tank level loop L3", [30 - i for i in range(10)])])
        self.assertEqual(predikce.prehled_senzoru(c, ted=TED)["co_nastane"], [])

    def test_nulove_a_ignorovane(self):
        c = _db([("plant", "Static pressure loop L4", [0.0] * 21), ("env", "outdoor temp", [5 + i for i in range(21)])])
        r = predikce.prehled_senzoru(c, ted=TED)
        self.assertEqual((r["co_nastane"], r["co_se_meni"], r["metrik"]), ([], [], 0))

    def test_bez_pravidla_jen_zmena(self):
        c = _db([("power", "Feed A load", [90] * 7 + [70] * 7)])
        r = predikce.prehled_senzoru(c, ted=TED)
        self.assertEqual(r["co_nastane"], [])
        z = r["co_se_meni"][0]
        self.assertEqual((z["delta"], z["host"]), (-20.0, "power"))
        self.assertIn("proti minulému týdnu: 90 → 70", z["text"])

    def test_zamrzle_se_nehlasi(self):
        c = _db([])
        for den, vmin, vmax, avg, n in (("2026-12-28", 0, 4514, 537.5, 21), ("2026-12-29", 4514, 4514, 4514, 8), ("2026-12-30", 4514, 4514, 4514, 6)):
            c.execute("INSERT INTO metric_daily VALUES ('plant','Unit 9 load',?,?,?,?,?,?)", (den, vmin, vmax, avg * n, n, avg))
        r = predikce.prehled_senzoru(c, ted=TED)
        self.assertEqual((r["co_se_meni"], r["metrik"]), ([], 0))

    def test_souhrny_bez_agentu_a_chybnych_cteni(self):
        c = _db([])
        c.execute("INSERT INTO agents VALUES ('node1')")
        metriky_den._agenti["ts"] = 0
        metriky_den.zaznamenej(c, [("2026-12-30T10:00:00", "node1", "temp_cpu", 50),
                                   ("2026-12-30T10:00:00", "plant", "Room temp A", 20),
                                   ("2026-12-30T10:05:00", "plant", "Room temp A", 22),
                                   ("2026-12-30T10:05:00", "power", "Feed B volts", 42949673.0)])
        self.assertEqual(c.execute("SELECT category, metric, vmin, vmax, n FROM metric_daily").fetchall(),
                         [("plant", "Room temp A", 20.0, 22.0, 2)])

    def test_skupina_z_pravidla(self):
        self.assertEqual(predikce.skupina_metriky("plant", "Return temp loop L2 sensor 4"), "loop L2")
        self.assertEqual(predikce.skupina_metriky("power", "Feed A load"), "power")


if __name__ == "__main__":
    unittest.main()
