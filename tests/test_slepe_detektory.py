"""Detektor, kteremu prestala chodit data, se hlasi (SENTINEL|stale_input)."""
import os
import tempfile
import time
import unittest
from unittest import mock

from sentinel import config, nalezy_text, plugin_manager


class _D:
    def __init__(self, name):
        self.name = name


class TestSlepeDetektory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.ted = time.time()
        for f, stari_h in (("who.log", 50), ("icinga.log", 1), ("login-secure-a.log", 30), ("login-secure-b.log", 2),
                           ("windows-x.log", 100)):
            p = os.path.join(self.dir, f)
            open(p, "w").close()
            os.utime(p, (self.ted - stari_h * 3600,) * 2)
        det = [{"plugin": "detector_who", "match_pattern": "who.log"},
               {"plugin": "detector_icinga", "match_pattern": "icinga.log"},
               {"plugin": "detector_security", "match_pattern": "login-secure-*.log"},
               {"plugin": "detector_windows", "match_pattern": "windows-*.log", "stale_hours": 0},
               {"plugin": "detector_siem", "match_pattern": "siem.log"},
               {"plugin": "detector_vypnuty", "match_pattern": "who.log", "enabled": False}]
        self.p = [mock.patch.object(config, "LOG_DIR", self.dir),
                  mock.patch.object(config, "DETECTORS", det),
                  mock.patch.object(config, "INPUT_STALE_HOURS", 24.0),
                  mock.patch.object(plugin_manager, "active_plugins",
                                    [(None, _D(d["plugin"])) for d in det])]
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()

    def test_jen_zamrzle(self):
        # who 50 h -> slepy; icinga cerstvy; security ma jeden cerstvy soubor -> ok;
        # windows vypnuto pres stale_hours 0; siem bez souboru -> preskocen; vypnuty -> ne
        self.assertEqual(plugin_manager.slepe_detektory(self.ted), [("detector_who", 50)])

    def test_prah_detektoru_prebije_vychozi(self):
        config.DETECTORS[0]["stale_hours"] = 72
        self.assertEqual(plugin_manager.slepe_detektory(self.ted), [])

    def test_issue_zalozi_a_vyresi(self):
        with mock.patch("sentinel.state.save_problem") as sp, mock.patch("sentinel.state.set_issue_severity"), \
             mock.patch("sentinel.state.resolve_problem") as rp:
            plugin_manager.report_stale_inputs()
            self.assertEqual(sp.call_args[0][0], "SENTINEL|stale_input")
            self.assertIn("detector_who (", sp.call_args[0][1]["last_line"])
            os.utime(os.path.join(self.dir, "who.log"), None)
            plugin_manager.report_stale_inputs()
            rp.assert_called_once()

    def test_anglicky_text(self):
        t = nalezy_text.text("Detektory bez novych dat: detector_who (50 h). Jejich vstupni logy se nemeni — zdroj dat nejspis prestal zapisovat.", "en")
        self.assertTrue(t.startswith("Detectors without new data: detector_who (50 h)."))


if __name__ == "__main__":
    unittest.main()
