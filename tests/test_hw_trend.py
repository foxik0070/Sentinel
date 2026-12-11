"""483: trend opotrebeni hardwaru z dennich souhrnu metrik agenta."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import hw_trend, state

TED = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _den(o):
    return (TED - timedelta(days=o)).strftime("%Y-%m-%d")


class Nalezy(unittest.TestCase):
    def test_disk_se_zaplni(self):
        r = [("disk_used_pct:/home", _den(o), 80 + (10 - o) * 1.0, 80 + (10 - o) * 1.0) for o in range(10, -1, -1)]
        z = hw_trend.nalezy(r, ted=TED)
        self.assertIn("disk_used_pct:/home", z)
        self.assertIn("full in about 10 days", z["disk_used_pct:/home"])

    def test_disk_pomalu_nebo_malo_dat(self):
        pomalu = [("disk_used_pct:/", _den(o), 50 + (10 - o) * 0.1, 50 + (10 - o) * 0.1) for o in range(10, -1, -1)]
        malo = [("disk_used_pct:/x", _den(o), 90 + o, 90 + o) for o in (2, 1, 0)]
        self.assertEqual(hw_trend.nalezy(pomalu + malo, ted=TED), {})

    def test_pocitadla_rostou_za_7_dni(self):
        r = [("smart_realloc:/dev/sda", _den(8), 4, 4), ("smart_realloc:/dev/sda", _den(0), 12, 12),
             ("edac_ce:mc0", _den(7), 5, 5), ("edac_ce:mc0", _den(0), 5, 5)]
        z = hw_trend.nalezy(r, ted=TED)
        self.assertIn("grew from 4 to 12", z["smart_realloc:/dev/sda"])
        self.assertNotIn("edac_ce:mc0", z)

    def test_opotrebeni_ssd(self):
        r = [("smart_wear_used_pct:/dev/nvme0n1", _den(o), 90 + (30 - o) * 0.1, 90 + (30 - o) * 0.1) for o in range(30, -1, -1)]
        self.assertIn("end of rated life", hw_trend.nalezy(r, ted=TED)["smart_wear_used_pct:/dev/nvme0n1"])

    def test_teplota_se_nehlasi(self):
        r = [("temp_cpu", _den(o), 90.0, 90.0) for o in range(10, -1, -1)]
        self.assertEqual(hw_trend.nalezy(r, ted=TED), {})


class Integrace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_souhrn_dne_a_vznik_a_zaniknuti_issue(self):
        c = sqlite3.connect(self.tmp.name)
        hw_trend.zaznamenej(c, "node1", {"smart_pending:/dev/sda": 1, "nesouvisejici": 5}, den="2026-01-01")
        hw_trend.zaznamenej(c, "node1", {"smart_pending:/dev/sda": 3}, den="2026-01-01")
        c.commit()
        self.assertEqual(c.execute("SELECT vmin, vmax, n, vlast FROM hw_daily").fetchall(), [(1.0, 3.0, 2, 3.0)])
        c.execute("DELETE FROM hw_daily")
        dnes = datetime.now(timezone.utc)
        for o, v in ((8, 2), (0, 9)):
            hw_trend.zaznamenej(c, "node1", {"smart_pending:/dev/sda": v}, den=(dnes - timedelta(days=o)).strftime("%Y-%m-%d"))
        c.commit(); c.close()
        with mock.patch("sentinel.notifier.notify"):
            hw_trend.vyhodnot("node1", force=True)
            klic = "HW_TREND|node1|smart_pending:/dev/sda"
            self.assertIn(klic, {i["key"] for i in state.get_active_issues()})
            # predpoved: kanal Predikce, zavaznost, texty v obou jazycich
            p = state.get_problem(klic)
            self.assertEqual(str(p.get("channel_type")).upper(), "PREDICTION")
            self.assertEqual(state.issue_severity(klic), "high")
            from sentinel import nalezy_text, user_notify
            det = p.get("details") or {}
            det = det.get("details", det) if not det.get("code") else det
            self.assertIn("přibylo 7 čekajících sektorů", nalezy_text.text("", "cs", det.get("code"), det.get("params")))
            self.assertIn("7 pending sectors added", nalezy_text.text("", "en", det.get("code"), det.get("params")))
            s = user_notify._normalizuj({})
            self.assertTrue(user_notify.chce_do_souhrnu(s, "admin", "prediction", "high", "node1", plugin="hw_trend"),
                            "Predikce jdou ve vychozim stavu do denniho souhrnu")
            c = sqlite3.connect(self.tmp.name); c.execute("UPDATE hw_daily SET vmax=2, vlast=2"); c.commit(); c.close()
            hw_trend.vyhodnot("node1", force=True)
            self.assertNotIn(klic, {i["key"] for i in state.get_active_issues()})


if __name__ == "__main__":
    unittest.main()
