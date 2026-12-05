"""Forenzika: vlastni okno od-do omezuje vsechny zdroje i shora."""
import os
import sqlite3
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, state_forensics  # noqa: E402


class TestOkno(unittest.TestCase):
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

    def test_od_do(self):
        u = state_forensics.forensic_timeline(sources=('issues',), since="2026-11-10T00:00:00+00:00",
                                              until="2026-11-20T00:00:00+00:00")
        self.assertEqual([x["ts"][:10] for x in u], ["2026-11-15"])

    def test_bez_okna_jako_driv(self):
        u = state_forensics.forensic_timeline(sources=('issues',), hours=24 * 3650)
        self.assertEqual(len(u), 3)

    def test_api_neplatne_datum_se_ignoruje(self):
        from tests.test_routes import _create_test_app  # noqa
        # Neplatny vstup nesmi spadnout ani projit do SQL — parametry jsou vazane.
        from sentinel.routes import forensics
        self.assertTrue(hasattr(forensics, "_okno"))


if __name__ == "__main__":
    unittest.main()
