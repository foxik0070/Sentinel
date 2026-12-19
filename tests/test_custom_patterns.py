"""Pattern Editor: an enabled custom pattern raises a finding on a match in its detector's log."""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import plugin_manager  # noqa: E402


class _Det:
    name = "services_detector"

    def process(self, lines, file_path):
        pass


class TestCustomPatterns(unittest.TestCase):

    def setUp(self):
        plugin_manager.invalidate_custom_patterns()
        self._orig = list(plugin_manager.active_plugins)
        import re
        plugin_manager.active_plugins[:] = [(re.compile(r"services\.log"), _Det())]

    def tearDown(self):
        plugin_manager.active_plugins[:] = self._orig
        plugin_manager.invalidate_custom_patterns()

    def _run(self, patterns, lines):
        with patch("sentinel.state.get_custom_patterns", return_value=patterns), \
             patch("sentinel.api.report_problem") as rp:
            plugin_manager.dispatch("/var/log/sentinel/logs/services.log", lines)
        return rp

    def test_match_raises_finding(self):
        rp = self._run([{"id": 7, "name": "OOM", "plugin": "services_detector",
                         "pattern": r"Out of memory", "channel": "infra", "enabled": 1}],
                       ["ok", "kernel: Out of memory: Killed process 42"])
        rp.assert_called_once()
        key, data = rp.call_args[0]
        self.assertEqual(key, "PATTERN|7|services.log")
        self.assertEqual(data["channel_type"], "infra")
        self.assertIn("Out of memory", data["last_line"])

    def test_no_match_nothing(self):
        rp = self._run([{"id": 7, "name": "OOM", "plugin": "services_detector",
                         "pattern": r"Out of memory", "channel": "infra", "enabled": 1}],
                       ["all is well"])
        rp.assert_not_called()

    def test_disabled_and_foreign_detector_ignored(self):
        rp = self._run([
            {"id": 1, "name": "a", "plugin": "services_detector", "pattern": "x", "channel": "infra", "enabled": 0},
            {"id": 2, "name": "b", "plugin": "other_detector", "pattern": "x", "channel": "infra", "enabled": 1},
        ], ["x"])
        rp.assert_not_called()

    def test_invalid_regex_does_not_break_dispatch(self):
        rp = self._run([{"id": 3, "name": "bad", "plugin": "services_detector",
                         "pattern": "(", "channel": "infra", "enabled": 1}], ["("])
        rp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
