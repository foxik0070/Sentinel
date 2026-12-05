"""#recurring = nalez se znovu objevuje, ne ze ho agent potvrzuje.

Driv: occurrence_count >= 3 za 24 h -> tag + zavaznost high. Potvrzeni prichazi
kazdou minutu, takze kazdy trvajici nalez byl po 3 minutach "opakovany" a high
(na produkci 180 ze 180 aktivnich, skutecne opakovane 2)."""
import os
import sqlite3
import tempfile
import threading
import unittest

from sentinel import state, state_issues


def _data(msg="Disk / je zaplneny"):
    return {"status": "active", "channel_type": "maintenance", "host": "h1",
            "plugin_name": "agent_storage_capacity_monitor", "last_line": msg}


class TestOpakovani(unittest.TestCase):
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

    def _tagy(self, k):
        return [r[0] for r in self._sql("SELECT tag FROM issue_tags WHERE problem_key=?", k)]

    def test_potvrzovani_neni_opakovani(self):
        for _ in range(6):
            state.save_problem("K|h1|disk", _data())
        self.assertEqual(self._tagy("K|h1|disk"), [])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0])

    def test_treti_vyskyt_za_den_je_opakovany(self):
        for _ in range(2):
            state.save_problem("K|h1|disk", _data())
            state.resolve_problem("K|h1|disk", reason="test")
        state.save_problem("K|h1|disk", _data())
        self.assertEqual(self._tagy("K|h1|disk"), ["recurring"])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0],
                          "opakovani zavaznost nemeni")

    def test_migrace_uklidi_falesne(self):
        state.save_problem("K|h1|disk", _data())
        self._sql("UPDATE problems SET severity='high' WHERE key='K|h1|disk'")
        self._sql("INSERT INTO issue_tags (problem_key, tag, created_by) VALUES ('K|h1|disk','recurring','system')")
        state.save_problem("K|h2|x", _data())
        self._sql("UPDATE problems SET severity='high' WHERE key='K|h2|x'")   # high z jineho zdroje
        state._local = threading.local(); state.init_db()
        self.assertEqual(self._tagy("K|h1|disk"), [])
        self.assertIsNone(self._sql("SELECT severity FROM problems WHERE key='K|h1|disk'")[0][0])
        self.assertEqual(self._sql("SELECT severity FROM problems WHERE key='K|h2|x'")[0][0], "high")


if __name__ == "__main__":
    unittest.main()


class TestTrvaAHost(unittest.TestCase):
    def test_odznak_trvani(self):
        from datetime import datetime, timedelta, timezone
        from sentinel.routes.issues import _trva_badge
        ted = datetime.now(timezone.utc)
        self.assertEqual(_trva_badge((ted - timedelta(minutes=20)).isoformat()), "")
        self.assertIn("trvá 5 h", _trva_badge((ted - timedelta(hours=5, minutes=10)).isoformat()))
        self.assertIn("trvá 16 dní", _trva_badge((ted - timedelta(days=16, hours=3)).isoformat()))
        self.assertEqual(_trva_badge("nesmysl"), "")

    def test_migrace_hosta_teplot(self):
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
