"""Aegis finding card shows what is blocked on the router because of it."""
import base64
import os
import unittest
from unittest import mock

from sentinel import aegis_block, config, state
from tests.test_routes import _create_test_app


class TestKartaBlokace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig = state.DB_FILE
        cls.app, cls.tmp = _create_test_app()
        cls.c = cls.app.test_client()
        cls.hdr = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem("AEGIS|sensor|sid:2025883",
                               {"channel_type": "SECURITY", "host": "sensor", "plugin_name": "aegis_ids",
                                "last_line": "IDS: ET EXPLOIT DVR — 1.2.3.4 → 192.168.2.253:80 (1×)"})

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls.orig; os.unlink(cls.tmp)

    def _html(self, blocks, lang="cs"):
        with mock.patch.object(aegis_block, "active_by_sid", return_value=blocks):
            return self.c.get("/api/modal_issues/all?lang=" + lang, headers=self.hdr).get_json()["html"]

    def test_block_on_card(self):
        h = self._html({2025883: [{"ip": "1.2.3.4", "until": "2027-01-10T20:30:30+00:00", "source": "severe"},
                                  {"ip": "5.6.7.8", "until": "", "source": "ha"}]})
        self.assertIn("data-i18n='aeg_blk_card'", h)
        self.assertIn("<b class='aeg-mono'>1.2.3.4</b>", h)
        self.assertIn("2027-01-10", h)
        self.assertIn("data-i18n='aeg_blk_src_severe'", h)
        self.assertIn("data-i18n='aeg_blk_forever'", h)

    def test_no_block_no_box(self):
        self.assertNotIn("aeg_blk_card", self._html({}))
        self.assertNotIn("aeg_blk_card", self._html({999: [{"ip": "1.2.3.4", "until": "", "source": "ui"}]}))


if __name__ == "__main__":
    unittest.main()
