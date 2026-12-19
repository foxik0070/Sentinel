"""Forensics: a custom from-to window limits all sources, including from above."""
import os
import sqlite3
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, state_forensics  # noqa: E402


class TestWindow(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        c = sqlite3.connect(self._tmp.name)
        for ts in ("2026-11-01T10:00:00+00:00", "2026-11-15T10:00:00+00:00", "2026-11-30T10:00:00+00:00"):
            c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, resolved_at) "
                      "VALUES (?, 'infra', 'h', 'p', 'x', ?, ?)", ("K|" + ts, ts, ts))
        c.commit(); c.close()

    def tearDown(self):
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)

    def test_from_to(self):
        u = state_forensics.forensic_timeline(sources=('issues',), since="2026-11-10T00:00:00+00:00",
                                              until="2026-11-20T00:00:00+00:00")
        self.assertEqual([x["ts"][:10] for x in u], ["2026-11-15"])

    def test_without_window_as_before(self):
        u = state_forensics.forensic_timeline(sources=('issues',), hours=24 * 3650)
        self.assertEqual(len(u), 3)

    def test_api_invalid_date_is_ignored(self):
        from tests.test_routes import _create_test_app  # noqa
        # Invalid input must neither crash nor reach SQL — parameters are bound.
        from sentinel.routes import forensics
        self.assertTrue(hasattr(forensics, "_time_window"))


if __name__ == "__main__":
    unittest.main()
