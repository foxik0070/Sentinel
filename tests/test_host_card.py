"""Host card: incidents, ROOT visibility and telemetry series only for the given host."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import host_card, state


class HostCard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        now = datetime.now(timezone.utc)
        with mock.patch("sentinel.notifier.notify"):
            for key, ch, host in (("A|1", "agent", "rpi5"), ("R|1", "root", "rpi5"), ("A|2", "agent", "other")):
                state.save_problem(key, {"status": "active", "channel_type": ch, "host": host, "last_line": key,
                                         "plugin_name": "p", "severity": "medium"})
        state.register_new_agent("rpi5", "t")
        c = sqlite3.connect(self.tmp.name)
        c.execute("UPDATE agents SET last_seen=?, agent_version='2026.12.018' WHERE hostname='rpi5'", (now.isoformat(),))
        for i in range(5):
            ts = (now - timedelta(hours=i)).isoformat()
            c.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", (ts, "Hardware", "temp.rpi5", 50 + i))
            c.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", (ts, "Hardware", "temp.rpi5x", 70))
        c.commit(); c.close()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_agent_online_and_version(self):
        a = host_card.data("rpi5", "admin")["agent"]
        self.assertTrue(a["online"])
        self.assertEqual(a["agent_version"], "2026.12.018")
        self.assertIsNone(host_card.data("missing", "admin")["agent"])

    def test_incidents_only_of_host_and_root_by_role(self):
        self.assertEqual({i["key"] for i in host_card.data("rpi5", "admin")["issues"]}, {"A|1", "R|1"})
        self.assertEqual({i["key"] for i in host_card.data("rpi5", "viewer")["issues"]}, {"A|1"})

    def test_telemetry_only_exact_host_name(self):
        names = [s["name"] for s in host_card.data("rpi5", "admin")["series"]]
        self.assertEqual(names, ["temp.rpi5"])
        self.assertEqual(len(host_card.data("rpi5", "admin")["series"][0]["points"]), 5)


if __name__ == "__main__":
    unittest.main()
