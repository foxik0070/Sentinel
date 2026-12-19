"""The top bar, the overview and the incident window classify findings the same way (channels.issue_list).

Previously the overview counted RT tickets (123 "critical", the window does not show them), and the
bar counted agent Maintenance among agent reports (13, the window showed 4)."""
import base64
import os
import re
import unittest
from unittest import mock

from sentinel import config, channels, overview, state
from tests.test_routes import _create_test_app


class TestListClassification(unittest.TestCase):
    def test_classification(self):
        S = channels.issue_list
        self.assertEqual(S({"key": "RT|Infra|1", "channel_type": "INFRA"}), "rt")
        self.assertEqual(S({"key": "AGENT|h|agent_security_vulnerability_scan", "channel_type": "MAINTENANCE"}), "agent")
        self.assertEqual(S({"key": "HW_TREND|h|disk_used_pct:/", "channel_type": "PREDICTION"}), "agent")
        self.assertEqual(S({"key": "AGENT|h|x", "channel_type": "SECURITY"}), "security")
        self.assertEqual(S({"key": "ICINGA|h|x", "channel_type": "INFRA"}), "infra")


class TestCountsMatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig = state.DB_FILE
        cls.app, cls.tmp = _create_test_app()
        cls.c = cls.app.test_client()
        cls.hdr = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        with mock.patch("sentinel.notifier.notify"):
            for key, ch in (("RT|Infra|1", "infra"), ("RT|Infra|2", "infra"),
                            ("AGENT|h1|agent_security_vulnerability_scan", "maintenance"),
                            ("AGENT|h1|agent_storage_capacity_monitor", "agent"),
                            ("HW_TREND|h1|disk_used_pct:/", "prediction"),
                            ("ICINGA|h2|disk", "infra")):
                state.save_problem(key, {"channel_type": ch.upper(), "host": key.split("|")[1],
                                         "last_line": "x " + key, "plugin_name": "p"})
                if key.startswith("RT|"):
                    state.set_issue_severity(key, "critical")

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls.orig; os.unlink(cls.tmp)

    def test_bar_overview_window(self):
        st = self.c.get("/api/status_check", headers=self.hdr).get_json()
        ov = overview.data("superadmin")
        agent_window = self.c.get("/api/modal_issues/agent", headers=self.hdr).get_json()["html"]
        infra_window = self.c.get("/api/modal_issues/infra", headers=self.hdr).get_json()["html"]
        cards = lambda h: len(re.findall(r'data-issue-card="1"', h))
        self.assertEqual(st["agent_issues"], 3)
        self.assertEqual(cards(agent_window), st["agent_issues"])
        self.assertEqual(cards(infra_window), st["issues"])
        self.assertEqual(st["rt_issues"], 2)
        self.assertEqual(ov["issues"]["podle_sev"]["critical"], 0, "RT is not among the overview incidents")
        self.assertEqual(ov["issues"]["celkem"], 4)
        self.assertEqual(ov["rt"], {"celkem": 2, "kriticke": 2}, "RT has its own tile in the overview")
        self.assertEqual(ov["rt"]["celkem"], st["rt_issues"])


if __name__ == "__main__":
    unittest.main()
