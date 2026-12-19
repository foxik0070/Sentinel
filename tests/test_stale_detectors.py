"""A detector that stopped receiving data is reported (SENTINEL|stale_input).

The finding message is stored in Czech and matched by the finding_text catalogue,
so the input sentence in test_english_text stays Czech."""
import os
import tempfile
import time
import unittest
from unittest import mock

from sentinel import config, finding_text, plugin_manager


class _D:
    def __init__(self, name):
        self.name = name


class TestBlindDetectors(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.now = time.time()
        for f, age_h in (("who.log", 50), ("icinga.log", 1), ("login-secure-a.log", 30), ("login-secure-b.log", 2),
                           ("windows-x.log", 100)):
            p = os.path.join(self.dir, f)
            open(p, "w").close()
            os.utime(p, (self.now - age_h * 3600,) * 2)
        det = [{"plugin": "detector_who", "match_pattern": "who.log"},
               {"plugin": "detector_icinga", "match_pattern": "icinga.log"},
               {"plugin": "detector_security", "match_pattern": "login-secure-*.log"},
               {"plugin": "detector_windows", "match_pattern": "windows-*.log", "stale_hours": 0},
               {"plugin": "detector_siem", "match_pattern": "siem.log"},
               {"plugin": "detector_disabled", "match_pattern": "who.log", "enabled": False}]
        self.p = [mock.patch.object(config, "LOG_DIR", self.dir),
                  mock.patch.object(config, "DETECTORS", det),
                  mock.patch.object(config, "INPUT_STALE_HOURS", 24.0),
                  mock.patch.object(plugin_manager, "active_plugins",
                                    [(None, _D(d["plugin"])) for d in det])]
        for x in self.p: x.start()

    def tearDown(self):
        for x in self.p: x.stop()

    def test_only_frozen(self):
        # who 50 h -> blind; icinga fresh; security has one fresh file -> ok;
        # windows disabled via stale_hours 0; siem without a file -> skipped; disabled -> no
        self.assertEqual(plugin_manager.stale_detectors(self.now), [("detector_who", 50)])

    def test_detector_threshold_overrides_default(self):
        config.DETECTORS[0]["stale_hours"] = 72
        self.assertEqual(plugin_manager.stale_detectors(self.now), [])

    def test_issue_raised_and_resolved(self):
        with mock.patch("sentinel.state.save_problem") as sp, mock.patch("sentinel.state.set_issue_severity"), \
             mock.patch("sentinel.state.resolve_problem") as rp:
            plugin_manager.report_stale_inputs()
            self.assertEqual(sp.call_args[0][0], "SENTINEL|stale_input")
            self.assertIn("detector_who (", sp.call_args[0][1]["last_line"])
            os.utime(os.path.join(self.dir, "who.log"), None)
            plugin_manager.report_stale_inputs()
            rp.assert_called_once()

    def test_english_text(self):
        t = finding_text.text("Detektory bez novych dat: detector_who (50 h). Jejich vstupni logy se nemeni — zdroj dat nejspis prestal zapisovat.", "en")
        self.assertTrue(t.startswith("Detectors without new data: detector_who (50 h)."))


if __name__ == "__main__":
    unittest.main()
