"""Only critical findings are confirmed manually; low/medium/high resolve on their own and go
into one summary message for all servers.

Previously every security finding that had passed waited for manual confirmation and every
"no longer happening" was a separate notification — a nightly update on ten
servers = ten messages and ten records to click away.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import notifier, state  # noqa: E402


class TestDigest(unittest.TestCase):
    def setUp(self):
        notifier._resolved_summary.clear()
        notifier._resolved_summary_timer = None

    def test_one_message_for_all(self):
        with patch.object(notifier.threading, "Timer") as T:
            notifier.add_to_resolved_summary("rpi", "agent_security_vulnerability_scan")
            notifier.add_to_resolved_summary("proxmox02", "agent_security_vulnerability_scan")
            self.assertEqual(T.call_count, 1, "the window is started only once")
        messages = []
        with patch.object(notifier, "notify", side_effect=lambda *a, **k: messages.append((a, k))):
            self.assertEqual(notifier.send_resolved_summary(), 2)
        self.assertEqual(len(messages), 1)
        a, k = messages[0]
        self.assertIn("rpi", a[3]); self.assertIn("proxmox02", a[3])
        self.assertIn("2 serverech", k["title"])
        self.assertEqual(notifier.send_resolved_summary(), 0, "after sending, the digest is empty")


class TestRule(unittest.TestCase):
    def test_ingest_manual_only_critical(self):
        with open(os.path.join(_ROOT, "sentinel", "routes", "agents.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("state.issue_severity(unique_key) == 'critical'", src)
        self.assertIn("add_to_resolved_summary(hostname, p_check)", src)
        self.assertNotIn("✅ VYŘEŠENO [auto]", src, "auto-resolution must not be sent one by one")


class TestCleanupOfPassed(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        # save_problem sends a notification in a thread for a new finding; it writes
        # into the test DB concurrently with the cleanup and the test sometimes failed.
        # Notifications are unrelated to the cleanup.
        self._notify = patch("sentinel.notifier.notify")
        self._notify.start()
        self.addCleanup(self._notify.stop)

    def tearDown(self):
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)

    def test_resolves_only_noncritical(self):
        for key, sev in (("AGENT|a|scan", "high"), ("AGENT|b|scan", "critical"), ("AGENT|c|scan", "")):
            state.save_problem(key, {"channel_type": "security", "host": key.split("|")[1],
                                     "last_line": "x", "plugin_name": "scan"})
            c = sqlite3.connect(self._tmp.name)
            c.execute("UPDATE problems SET severity=?, cleared_at='2026-12-03T00:00:00' WHERE key=?", (sev, key))
            c.commit(); c.close()
        done = state.resolve_cleared_noncritical()
        self.assertEqual(sorted(k for k, _ in done), ["AGENT|a|scan", "AGENT|c|scan"])
        c = sqlite3.connect(self._tmp.name)
        remaining = [r[0] for r in c.execute("SELECT key FROM problems")]
        c.close()
        self.assertEqual(remaining, ["AGENT|b|scan"], "critical waits for a human")


if __name__ == "__main__":
    unittest.main()


class TestChannelFromHistory(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()

    def tearDown(self):
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)

    def _hist(self, key, ch, start, end):
        c = sqlite3.connect(self._tmp.name)
        c.execute("INSERT INTO issue_history (key, channel_type, first_seen, resolved_at) VALUES (?,?,?,?)",
                  (key, ch, start, end)); c.commit(); c.close()

    def test_channel_from_history_not_from_key(self):
        """AGENT|host|plugin — the third part is the plugin; previously the digest was never sent."""
        self._hist("AGENT|h|agent_security_vulnerability_scan", "SECURITY",
                   "2026-12-03T00:00:00+00:00", "2026-12-03T02:00:00+00:00")
        self.assertTrue(state.resolved_security_long_enough("AGENT|h|agent_security_vulnerability_scan"))

    def test_flapping_does_not_go_to_digest(self):
        self._hist("AGENT|h|fail2ban_honeypot", "security",
                   "2026-12-03T00:00:00+00:00", "2026-12-03T00:06:00+00:00")
        self.assertFalse(state.resolved_security_long_enough("AGENT|h|fail2ban_honeypot"))

    def test_other_channel_no(self):
        self._hist("AGENT|h|disk", "infra", "2026-12-03T00:00:00+00:00", "2026-12-03T05:00:00+00:00")
        self.assertFalse(state.resolved_security_long_enough("AGENT|h|disk"))
