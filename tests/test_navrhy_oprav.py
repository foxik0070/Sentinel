"""Automaticke navrhy oprav: jen kriticke/bezpecnostni incidenty a pro tentyz
issue nejvys jeden navrh za AUTO_REMEDIATION_REPEAT_HOURS."""
import os
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from sentinel import actions, config, state


def _pocet(db):
    c = sqlite3.connect(db)
    try:
        return c.execute("SELECT count(*) FROM actions").fetchone()[0]
    finally:
        c.close()


class NavrhyOprav(unittest.TestCase):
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

    def test_bezny_incident_navrh_nedostane(self):
        actions.maybe_suggest_remediation("K|1", self._issue("K|1", "agent", "medium"))
        self.assertEqual(_pocet(self.tmp.name), 0)

    def test_kriticky_a_bezpecnostni_ano(self):
        actions.maybe_suggest_remediation("K|2", self._issue("K|2", "agent", "critical"))
        actions.maybe_suggest_remediation("K|3", self._issue("K|3", "security", "medium"))
        self.assertEqual(_pocet(self.tmp.name), 2)

    def test_opakovany_vyskyt_nezalozi_novy_navrh(self):
        d = self._issue("K|4", "agent", "critical")
        actions.maybe_suggest_remediation("K|4", d)
        c = sqlite3.connect(self.tmp.name); c.execute("UPDATE actions SET status='expired'"); c.commit(); c.close()
        actions.maybe_suggest_remediation("K|4", d)
        self.assertEqual(_pocet(self.tmp.name), 1)

    def test_rozsah_all_vraci_puvodni_chovani(self):
        with mock.patch.object(config, "AUTO_REMEDIATION_SCOPE", "all"):
            actions.maybe_suggest_remediation("K|5", self._issue("K|5", "agent", "medium"))
        self.assertEqual(_pocet(self.tmp.name), 1)

    def test_detektor_primo_bez_ulozeneho_kritickeho_issue_nic(self):
        with mock.patch.object(state, "enqueue_message") as fronta:
            actions.suggest_remediation("C", "mount", "node1", "x", "NEULOZENY|1")
        fronta.assert_not_called()


if __name__ == "__main__":
    unittest.main()
