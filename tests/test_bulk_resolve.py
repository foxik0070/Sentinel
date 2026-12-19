"""Closing several findings at once: admin only, a note is required, every finding keeps who closed it and why."""
import base64
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


def _b64(k):
    return base64.b64encode(k.encode()).decode()


class TestBulkResolve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def _auth(self):
        c = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        return {"Authorization": "Basic " + c}

    def _problem(self, key):
        conn = state._get_conn()
        conn.execute("INSERT OR REPLACE INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) "
                     "VALUES (?, 'INFRA', 'h', 'p', 'x', datetime('now'), 'active')", (key,))
        conn.commit()
        conn.close()

    def _post(self, body):
        return self.client.post("/api/issues/bulk_resolve", json=body, headers=self._auth())

    def test_closes_the_selected_findings_with_author_and_note(self):
        for k in ("B|h|1", "B|h|2"):
            self._problem(k)
        r = self._post({"keys": [_b64("B|h|1"), _b64("B|h|2")], "note": "maintenance done"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["resolved"], 2)
        self.assertIsNone(state.get_problem("B|h|1"))
        conn = state._get_conn()
        rows = conn.execute("SELECT resolve_reason, resolved_by FROM issue_history WHERE key IN ('B|h|1','B|h|2')").fetchall()
        conn.close()
        self.assertEqual(len(rows), 2)
        for reason, by in rows:
            self.assertEqual(reason, "manual:maintenance done")
            self.assertEqual(by, config.WEB_USER)

    def test_a_note_is_required(self):
        self._problem("B|h|3")
        for note in ("", "   ", None):
            r = self._post({"keys": [_b64("B|h|3")], "note": note})
            self.assertEqual(r.status_code, 400)
        self.assertIsNotNone(state.get_problem("B|h|3"))

    def test_unknown_and_broken_keys_are_skipped_not_fatal(self):
        self._problem("B|h|4")
        r = self._post({"keys": [_b64("B|h|4"), _b64("B|h|none"), "!!!not-base64"], "note": "ok"})
        j = r.get_json()
        self.assertEqual((r.status_code, j["resolved"], j["skipped"]), (200, 1, 2))

    def test_empty_and_oversized_selections_are_refused(self):
        self.assertEqual(self._post({"keys": [], "note": "x"}).status_code, 400)
        self.assertEqual(self._post({"keys": [_b64("k%d" % i) for i in range(201)], "note": "x"}).status_code, 400)

    def test_a_long_note_is_cut(self):
        self._problem("B|h|5")
        self._post({"keys": [_b64("B|h|5")], "note": "n" * 500})
        conn = state._get_conn()
        reason = conn.execute("SELECT resolve_reason FROM issue_history WHERE key='B|h|5'").fetchone()[0]
        conn.close()
        self.assertLessEqual(len(reason), len("manual:") + 120)


if __name__ == "__main__":
    unittest.main()
