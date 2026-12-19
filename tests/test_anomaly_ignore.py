"""TELEMETRY_ANOMALY_IGNORE — metrics for which a jump is not reported.

These tests originally lived with port_detector, which is unrelated. The
detector moved to sentinel-plugins; this belongs to Sentinel.
"""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config


class TestAnomalyIgnore(unittest.TestCase):
    def test_default_ignores_ai_sessions(self):
        import fnmatch
        self.assertTrue(any(fnmatch.fnmatch('ai_sessions', p)
                            for p in config.TELEMETRY_ANOMALY_IGNORE))

    def test_ignore_list_checked_in_detection(self):
        import glob
        src = ''.join(open(f, encoding='utf-8').read() for f in sorted(glob.glob(os.path.join(_ROOT, 'sentinel', 'state_issues*.py'))))
        self.assertIn('TELEMETRY_ANOMALY_IGNORE', src)



if __name__ == '__main__':
    unittest.main()
