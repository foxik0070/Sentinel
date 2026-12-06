"""Karta nalezu: cely text (zadne zkraceni) a viditelna zavaznost."""
import base64
import os
import unittest
from unittest import mock

from sentinel import config, state
from tests.test_routes import _create_test_app

DLOUHY = ("Repeated failed logins in the last 60m (10-50 attempts), most from 192.0.2.10 (mgmt.example.org). "
          "Most tried key: SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg. Most targeted account: root.")


class TestKarta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig = state.DB_FILE
        cls.app, cls.tmp = _create_test_app()
        cls.c = cls.app.test_client()
        cls.hdr = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem("AGENT|node1|agent_security_auth_failures",
                               {"channel_type": "SECURITY", "host": "node1", "last_line": DLOUHY,
                                "plugin_name": "agent_security_auth_failures"})
            state.set_issue_severity("AGENT|node1|agent_security_auth_failures", "high")

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls.orig; os.unlink(cls.tmp)

    def test_cely_text_a_stitek(self):
        h = self.c.get("/api/modal_issues/security", headers=self.hdr).get_json()["html"]
        self.assertIn("cílový účet root", h, "konec dlouheho textu musi byt na karte")
        self.assertIn("class='sev-chip sev-high'", h)
        self.assertIn("Vysoká", h)
        self.assertIn("border-left:4px solid var(--sev-high)", h)
        self.assertIn("class='kat-chip'>Bezpečnost<", h)

    def test_anglicky(self):
        h = self.c.get("/api/modal_issues/security?lang=en", headers=self.hdr).get_json()["html"]
        self.assertIn("High", h)
        self.assertIn(">Security<", h)


if __name__ == "__main__":
    unittest.main()
