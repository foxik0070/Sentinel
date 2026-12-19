"""Home overview (/api/overview): counts, visibility, agents, news, heatmap.

Response field names (celkem, podle_sev, heatmapa, ...) are the API contract."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import overview, state


class Overview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        now = datetime.now(timezone.utc)
        self.before = (now - timedelta(hours=2)).isoformat()
        for key, ch, sev, host in (("SEC|a", "security", "critical", "web01"), ("SEC|b", "security", "", "web01"),
                                   ("AG|c", "agent", "medium", "db01"), ("ROOT|d", "root", "high", "db01")):
            with mock.patch("sentinel.notifier.notify"):
                state.save_problem(key, {"status": "active", "channel_type": ch, "severity": sev, "host": host,
                                         "last_line": f"message {key}", "plugin_name": "p",
                                         "last_seen": now.isoformat()})
        state.register_new_agent("web01", "t1"); state.register_new_agent("db01", "t2")
        c = sqlite3.connect(self.tmp.name)
        c.execute("UPDATE agents SET last_seen=? WHERE hostname='web01'", (now.isoformat(),))
        c.execute("UPDATE agents SET last_seen=? WHERE hostname='db01'", ((now - timedelta(hours=1)).isoformat(),))
        c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) "
                  "VALUES ('X|1','security','web01','p','x',?,?,?)", (self.before, self.before, now.isoformat()))
        c.commit(); c.close()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_root_seen_by_admin_and_superadmin(self):
        self.assertEqual(overview.data("viewer")["issues"]["celkem"], 3)
        self.assertEqual(overview.data("admin")["issues"]["celkem"], 4)
        self.assertEqual(overview.data("superadmin")["issues"]["celkem"], 4)
        self.assertNotIn("root", overview.data("viewer")["heatmapa"]["kategorie"])

    def test_severity_as_in_notifications(self):
        s = overview.data("viewer")["issues"]["podle_sev"]
        self.assertEqual(s["critical"], 1)
        self.assertEqual(s["high"], 1, "security without severity = high (as in notifications)")
        self.assertEqual(s["medium"], 1)

    def test_agent_offline_by_heartbeat(self):
        a = overview.data("admin")["agenti"]
        self.assertEqual((a["celkem"], a["offline"]), (2, 1))
        self.assertEqual(a["offline_hosty"], ["db01"])

    def test_trend_and_resolved(self):
        t = overview.data("admin")["trend"]
        self.assertEqual(len(t["nove_po_hodinach"]), 24)
        self.assertGreaterEqual(sum(t["nove_po_hodinach"]), 4)
        self.assertEqual(t["vyreseno_24h"], 1)

    def test_since_last_visit(self):
        self.assertIsNone(overview.data("viewer")["od_posledne"])
        o = overview.data("viewer", since=self.before)["od_posledne"]
        self.assertEqual(o["vyresene"], 1)
        self.assertEqual(o["nove"], 3)
        self.assertEqual(o["polozky"][0]["severity"], "critical", "most severe first")

    def test_heatmap_worst_severity(self):
        hm = {h["host"]: h for h in overview.data("admin")["heatmapa"]["hosty"]}
        self.assertEqual(hm["web01"]["security"], "critical")
        self.assertEqual(hm["db01"]["agent"], "medium")
        self.assertEqual(overview.data("admin")["heatmapa"]["hosty"][0]["host"], "web01", "worst on top")


if __name__ == "__main__":
    unittest.main()
