"""Hlavnim zdrojem je agent: duplicitni nalez collectoru se u stroje s agentem nezaklada."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import state, state_issues


class TestDuplicityAgenta(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        state_issues._invalidate_ignored()
        state_issues._agent_zije_cache.update(ts=0.0, hosty=set())

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)
        state_issues._agent_zije_cache.update(ts=0.0, hosty=set())

    def _agent(self, host, pred_min):
        c = sqlite3.connect(self.tmp.name)
        ls = (datetime.now(timezone.utc) - timedelta(minutes=pred_min)).isoformat()
        c.execute("INSERT INTO agents (hostname, token, last_seen, status) VALUES (?,?,?,'ONLINE')", (host, "t" + host, ls))
        c.commit(); c.close()
        state_issues._agent_zije_cache.update(ts=0.0)

    def _restart(self, host):
        return state.save_problem("AUDIT|%s|reboot" % host, {"status": "active", "channel_type": "infra",
            "host": host, "plugin_name": "audit_detector", "last_line": "System reboot required."})

    def test_stroj_s_agentem_bez_duplicity(self):
        self._agent("proxmox02", 2)
        self.assertFalse(self._restart("proxmox02"))
        self.assertIsNone(state.get_problem("AUDIT|proxmox02|reboot"))

    def test_stroj_bez_agenta_hlasi(self):
        self.assertTrue(self._restart("nas"))

    def test_zmlkly_agent_collector_zalohuje(self):
        self._agent("proxmox02", 120)
        self.assertTrue(self._restart("proxmox02"))

    def test_zalozena_duplicita_se_vyresi(self):
        self.assertTrue(self._restart("proxmox02"))
        self._agent("proxmox02", 1)
        self._restart("proxmox02")
        self.assertIsNone(state.get_problem("AUDIT|proxmox02|reboot"))

    def test_jine_detektory_nedotceny(self):
        self._agent("proxmox02", 1)
        self.assertTrue(state.save_problem("SYS|proxmox02|x", {"status": "active", "channel_type": "infra",
            "host": "proxmox02", "plugin_name": "system_detector", "last_line": "kernel: error"}))


if __name__ == "__main__":
    unittest.main()


class TestUklidDuplicit(TestDuplicityAgenta):
    def test_hodinovy_uklid_vyresi_zalozene(self):
        self.assertTrue(self._restart("proxmox02"))
        self.assertTrue(self._restart("nas"))
        self._agent("proxmox02", 1)
        self.assertEqual(state.resolve_agent_duplicates(), 1)
        self.assertIsNone(state.get_problem("AUDIT|proxmox02|reboot"))
        self.assertIsNotNone(state.get_problem("AUDIT|nas|reboot"))
