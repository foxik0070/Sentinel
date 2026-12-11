"""Uvodni prehled (/api/overview): pocty, viditelnost, agenti, novinky, heatmapa."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import overview, state


class Prehled(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        ted = datetime.now(timezone.utc)
        self.pred = (ted - timedelta(hours=2)).isoformat()
        for key, ch, sev, host in (("SEC|a", "security", "critical", "web01"), ("SEC|b", "security", "", "web01"),
                                   ("AG|c", "agent", "medium", "db01"), ("ROOT|d", "root", "high", "db01")):
            with mock.patch("sentinel.notifier.notify"):
                state.save_problem(key, {"status": "active", "channel_type": ch, "severity": sev, "host": host,
                                         "last_line": f"zprava {key}", "plugin_name": "p",
                                         "last_seen": ted.isoformat()})
        state.register_new_agent("web01", "t1"); state.register_new_agent("db01", "t2")
        c = sqlite3.connect(self.tmp.name)
        c.execute("UPDATE agents SET last_seen=? WHERE hostname='web01'", (ted.isoformat(),))
        c.execute("UPDATE agents SET last_seen=? WHERE hostname='db01'", ((ted - timedelta(hours=1)).isoformat(),))
        c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) "
                  "VALUES ('X|1','security','web01','p','x',?,?,?)", (self.pred, self.pred, ted.isoformat()))
        c.commit(); c.close()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_root_vidi_admin_i_superadmin(self):
        self.assertEqual(overview.data("viewer")["issues"]["celkem"], 3)
        self.assertEqual(overview.data("admin")["issues"]["celkem"], 4)
        self.assertEqual(overview.data("superadmin")["issues"]["celkem"], 4)
        self.assertNotIn("root", overview.data("viewer")["heatmapa"]["kategorie"])

    def test_zavaznost_jako_notifikace(self):
        s = overview.data("viewer")["issues"]["podle_sev"]
        self.assertEqual(s["critical"], 1)
        self.assertEqual(s["high"], 1, "security bez zavaznosti = high (jako notifikace)")
        self.assertEqual(s["medium"], 1)

    def test_agent_offline_podle_heartbeatu(self):
        a = overview.data("admin")["agenti"]
        self.assertEqual((a["celkem"], a["offline"]), (2, 1))
        self.assertEqual(a["offline_hosty"], ["db01"])

    def test_trend_a_vyresene(self):
        t = overview.data("admin")["trend"]
        self.assertEqual(len(t["nove_po_hodinach"]), 24)
        self.assertGreaterEqual(sum(t["nove_po_hodinach"]), 4)
        self.assertEqual(t["vyreseno_24h"], 1)

    def test_od_posledni_navstevy(self):
        self.assertIsNone(overview.data("viewer")["od_posledne"])
        o = overview.data("viewer", since=self.pred)["od_posledne"]
        self.assertEqual(o["vyresene"], 1)
        self.assertEqual(o["nove"], 3)
        self.assertEqual(o["polozky"][0]["severity"], "critical", "nejzavaznejsi prvni")

    def test_heatmapa_nejhorsi_zavaznost(self):
        hm = {h["host"]: h for h in overview.data("admin")["heatmapa"]["hosty"]}
        self.assertEqual(hm["web01"]["security"], "critical")
        self.assertEqual(hm["db01"]["agent"], "medium")
        self.assertEqual(overview.data("admin")["heatmapa"]["hosty"][0]["host"], "web01", "nejhorsi nahore")


if __name__ == "__main__":
    unittest.main()
