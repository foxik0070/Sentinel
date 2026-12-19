"""Automatic remediation proposals: only critical/security incidents, and for the same
issue at most one proposal per AUTO_REMEDIATION_REPEAT_HOURS."""
import os
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from sentinel import actions, config, state


def _count(db):
    c = sqlite3.connect(db)
    try:
        return c.execute("SELECT count(*) FROM actions").fetchone()[0]
    finally:
        c.close()


class RemediationProposals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        self.p = [mock.patch.object(config, "AUTO_REMEDIATION_ENABLED", True),
                  mock.patch.object(config, "AUTO_REMEDIATION_SCOPE", "critical"),
                  mock.patch.object(config, "AUTO_REMEDIATION_REPEAT_HOURS", 24.0),
                  mock.patch.object(state, "frontend_queue", mock.Mock())]
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def _issue(self, key, channel, severity):
        return {"status": "active", "channel_type": channel, "severity": severity, "host": "node1",
                "plugin_name": "agent_systemd_global_monitor",
                "last_line": "Systemd subsystem alert! Failed units detected: demo.service"}

    def test_ordinary_incident_gets_no_proposal(self):
        actions.maybe_suggest_remediation("K|1", self._issue("K|1", "agent", "medium"))
        self.assertEqual(_count(self.tmp.name), 0)

    def test_critical_and_security_yes(self):
        actions.maybe_suggest_remediation("K|2", self._issue("K|2", "agent", "critical"))
        actions.maybe_suggest_remediation("K|3", self._issue("K|3", "security", "medium"))
        self.assertEqual(_count(self.tmp.name), 2)

    def test_repeated_occurrence_creates_no_new_proposal(self):
        d = self._issue("K|4", "agent", "critical")
        actions.maybe_suggest_remediation("K|4", d)
        c = sqlite3.connect(self.tmp.name); c.execute("UPDATE actions SET status='expired'"); c.commit(); c.close()
        actions.maybe_suggest_remediation("K|4", d)
        self.assertEqual(_count(self.tmp.name), 1)

    def test_scope_all_restores_original_behaviour(self):
        with mock.patch.object(config, "AUTO_REMEDIATION_SCOPE", "all"):
            actions.maybe_suggest_remediation("K|5", self._issue("K|5", "agent", "medium"))
        self.assertEqual(_count(self.tmp.name), 1)

    def test_detector_directly_without_stored_critical_issue_nothing(self):
        with mock.patch.object(state, "enqueue_message") as queue:
            actions.suggest_remediation("C", "mount", "node1", "x", "NOT_STORED|1")
        queue.assert_not_called()


if __name__ == "__main__":
    unittest.main()
