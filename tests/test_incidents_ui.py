"""UI stage 4: issue timeline, unified list, Undo instead of confirmation."""
import os
import re
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from sentinel import issue_timeline, state

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")


class Timeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem("SEC|h|x", {"status": "active", "channel_type": "security", "host": "h",
                                           "last_line": "attack", "plugin_name": "p", "severity": "high"})
        c = sqlite3.connect(self.tmp.name)
        c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) "
                  "VALUES ('SEC|h|x','security','h','p','earlier','2026-11-01T10:00:00','2026-11-01T11:00:00','2026-11-01T12:00:00')")
        c.execute("INSERT INTO issue_comments (problem_key, author, text, created_at) VALUES ('SEC|h|x','alice','investigating','2026-12-01T09:00:00')")
        c.execute("INSERT INTO autonomy_log (ts, kind, host, action, success, detail, trigger_key) "
                  "VALUES ('2026-12-01T09:30:00','update','h','/usr/local/sbin/sentinel-update',1,'','SEC|h|x')")
        c.commit(); c.close()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)

    def test_combines_events_from_all_sources(self):
        d = issue_timeline.data("SEC|h|x")
        self.assertEqual(d["issue"]["severity"], "high")
        kinds = [u["typ"] for u in d["events"]]
        for t in ("opened", "resolved", "opened_before", "comment", "autonomy"):
            self.assertIn(t, kinds)
        ts = [str(u["ts"]) for u in d["events"]]
        self.assertEqual(ts, sorted(ts, reverse=True), "newest on top")

    def test_nonexistent(self):
        self.assertEqual(issue_timeline.data("NONE"), {"issue": None, "events": []})


class UndoInsteadOfConfirm(unittest.TestCase):
    def test_actions_without_confirm_and_deferred(self):
        s = open(os.path.join(ROOT, "static", "script-agents.js"), encoding="utf-8").read()
        for fn in ("_ignoreIssue", "_resolveIssue", "_deleteIssue"):
            body = s[s.index(f"async function {fn}("):].split("\n}\n", 1)[0]
            self.assertNotIn("confirm(", body, fn)
            self.assertIn("_incDeferredAction(", body, fn)

    def test_new_detail_did_not_overwrite_old_timeline(self):
        r = ''.join(open(_f, encoding='utf-8').read() for _f in __import__('glob').glob(os.path.join(os.path.join(ROOT, "routes"), 'issues*.py')))
        self.assertEqual(len(re.findall(r"route\('/api/issues/<key_b64>/timeline'", r)), 1)
        self.assertEqual(len(re.findall(r"route\('/api/issues/<key_b64>/detail'", r)), 1)
        self.assertIn("'all'", r.split("def get_modal_issues_html")[1].split("\n\n")[0])


if __name__ == "__main__":
    unittest.main()
