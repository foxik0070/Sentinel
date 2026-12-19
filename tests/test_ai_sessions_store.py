"""Captured AI sessions: identity, closing and retention.

The main risk is not data loss but bloat — `root_audit` once
grew to 101 thousand rows precisely because every poll created a new record.
The tests therefore mainly pin that a repeated poll does NOT add rows.
"""
import os
import sys
import sqlite3
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_issues as si


def _session(pid=101, started="2026-10-23T08:00:00+00:00", user="foxik",
             tool="Claude Code", category="cli", **kw):
    s = {"pid": pid, "started_at": started, "user": user, "tool": tool,
         "category": category, "model": "", "cwd": "/root/git", "cmdline": "claude"}
    s.update(kw)
    return s


class AiSessionsBase(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        conn = sqlite3.connect(self.db_path)
        conn.execute('''CREATE TABLE ai_sessions
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         host TEXT NOT NULL, username TEXT DEFAULT '',
                         tool TEXT DEFAULT '', category TEXT DEFAULT '',
                         model TEXT DEFAULT '', pid INTEGER, cwd TEXT DEFAULT '',
                         cmdline TEXT DEFAULT '', remote TEXT DEFAULT '',
                         started_at TEXT, first_seen TEXT, last_seen TEXT,
                         ended_at TEXT, is_active INTEGER DEFAULT 1)''')
        conn.execute('CREATE UNIQUE INDEX idx_ai_sessions_ident '
                     'ON ai_sessions(host, pid, started_at)')
        conn.commit()
        conn.close()
        self._orig = si._get_conn
        si._get_conn = lambda: sqlite3.connect(self.db_path)

    def tearDown(self):
        si._get_conn = self._orig
        os.unlink(self.db_path)

    def rows(self, where=""):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(
                "SELECT host, username, tool, pid, started_at, is_active, ended_at, last_seen "
                "FROM ai_sessions " + where).fetchall()
        finally:
            conn.close()


class TestIdentity(AiSessionsBase):
    def test_repeated_poll_does_not_add_rows(self):
        for _ in range(20):
            si.save_ai_sessions("rpi5", [_session()])
        self.assertEqual(len(self.rows()), 1, "every poll created a new row")

    def test_repeated_poll_refreshes_last_seen(self):
        si.save_ai_sessions("rpi5", [_session()])
        first = self.rows()[0][7]
        si.save_ai_sessions("rpi5", [_session(cmdline="claude --resume")])
        row = self.rows()[0]
        self.assertGreaterEqual(row[7], first)
        self.assertEqual(row[5], 1)

    def test_same_pid_different_start_is_a_new_session(self):
        # After a host restart the pid is recycled — a different start time = a different session.
        si.save_ai_sessions("rpi5", [_session(pid=101, started="2026-10-23T08:00:00+00:00")])
        si.save_ai_sessions("rpi5", [_session(pid=101, started="2026-10-23T09:00:00+00:00")])
        self.assertEqual(len(self.rows()), 2)

    def test_missing_start_time_still_dedupes(self):
        # started_at=None is stored as '' — two NULLs are not equal in a UNIQUE index
        # and every poll would otherwise add a row.
        for _ in range(5):
            si.save_ai_sessions("rpi5", [_session(started=None)])
        self.assertEqual(len(self.rows()), 1)

    def test_hosts_do_not_collide(self):
        si.save_ai_sessions("rpi5", [_session()])
        si.save_ai_sessions("monitor.example.com", [_session()])
        self.assertEqual(len(self.rows()), 2)


class TestLifecycle(AiSessionsBase):
    def test_session_that_stops_being_reported_is_closed(self):
        si.save_ai_sessions("rpi5", [_session(pid=101), _session(pid=102)])
        si.save_ai_sessions("rpi5", [_session(pid=101)])
        closed = self.rows("WHERE is_active = 0")
        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0][3], 102)
        self.assertIsNotNone(closed[0][6], "ended_at must be filled in")

    def test_empty_list_closes_everything_on_that_host(self):
        si.save_ai_sessions("rpi5", [_session(pid=101), _session(pid=102)])
        si.save_ai_sessions("rpi5", [])
        self.assertEqual(len(self.rows("WHERE is_active = 1")), 0)

    def test_empty_list_does_not_touch_other_hosts(self):
        si.save_ai_sessions("rpi5", [_session()])
        si.save_ai_sessions("monitor.example.com", [])
        self.assertEqual(len(self.rows("WHERE is_active = 1")), 1)

    def test_returning_session_reopens_instead_of_duplicating(self):
        # One missed cycle must not create a second record of the same session.
        si.save_ai_sessions("rpi5", [_session()])
        si.save_ai_sessions("rpi5", [])
        si.save_ai_sessions("rpi5", [_session()])
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][5], 1)
        self.assertIsNone(rows[0][6], "ended_at must be cleared")

    def test_session_without_pid_is_skipped(self):
        si.save_ai_sessions("rpi5", [{"user": "x", "tool": "y"}])
        self.assertEqual(len(self.rows()), 0)


class TestRetention(AiSessionsBase):
    def test_finished_sessions_are_capped_per_host(self):
        from sentinel import config
        orig = getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30)
        config.AI_SESSIONS_HISTORY_PER_HOST = 5
        try:
            for pid in range(100, 140):
                si.save_ai_sessions("rpi5", [_session(pid=pid, started=f"2026-10-23T08:{pid-100:02d}:00+00:00")])
            si.save_ai_sessions("rpi5", [])
            self.assertLessEqual(len(self.rows("WHERE is_active = 0")), 5)
        finally:
            config.AI_SESSIONS_HISTORY_PER_HOST = orig

    def test_active_sessions_survive_the_cap(self):
        from sentinel import config
        orig = getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30)
        config.AI_SESSIONS_HISTORY_PER_HOST = 2
        try:
            batch = [_session(pid=p, started=f"2026-10-23T08:{p-100:02d}:00+00:00")
                     for p in range(100, 110)]
            si.save_ai_sessions("rpi5", batch)
            self.assertEqual(len(self.rows("WHERE is_active = 1")), 10)
        finally:
            config.AI_SESSIONS_HISTORY_PER_HOST = orig

    def test_broken_payload_does_not_raise(self):
        si.save_ai_sessions("rpi5", [{"pid": "not a number", "started_at": "x"}])


if __name__ == '__main__':
    unittest.main()


class TestStale(AiSessionsBase):
    """An agent that stops reporting entirely must not leave sessions hanging active."""

    def _age_rows(self, minutes):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("UPDATE ai_sessions SET last_seen = datetime('now', ?)",
                         (f'-{minutes} minutes',))
            conn.commit()
        finally:
            conn.close()

    def test_forgotten_host_sessions_are_closed(self):
        si.save_ai_sessions("dead-host", [_session()])
        self._age_rows(120)
        # A report from another host; the dead one will never send anything again.
        si.save_ai_sessions("other-host", [_session(pid=999)])
        closed = self.rows("WHERE host = 'dead-host'")
        self.assertEqual(closed[0][5], 0, "a session of a forgotten host stayed active")
        self.assertIsNotNone(closed[0][6], "ended_at must be filled in")

    def test_recently_confirmed_sessions_survive(self):
        si.save_ai_sessions("rpi5", [_session()])
        si.save_ai_sessions("other-host", [_session(pid=999)])
        self.assertEqual(len(self.rows("WHERE is_active = 1")), 2)

    def test_stale_threshold_is_configurable(self):
        from sentinel import config
        orig = getattr(config, 'AI_SESSIONS_STALE_MINUTES', 30)
        config.AI_SESSIONS_STALE_MINUTES = 240
        try:
            si.save_ai_sessions("slow-host", [_session()])
            self._age_rows(120)
            si.save_ai_sessions("other-host", [_session(pid=999)])
            self.assertEqual(self.rows("WHERE host = 'slow-host'")[0][5], 1)
        finally:
            config.AI_SESSIONS_STALE_MINUTES = orig


class TestModalQuery(AiSessionsBase):
    """The /api/ai_sessions query: the cap may trim only finished sessions.

    The badge in the header counts all active ones. When the partition included them too,
    a host with hundreds of processes returned 30 of them and the badge number did not match
    anything visible in the modal.
    """

    # Kept identical to the query in routes/main.py:get_ai_sessions.
    SQL = ("SELECT host, is_active FROM ("
           "  SELECT *, ROW_NUMBER() OVER (PARTITION BY host, is_active"
           "                               ORDER BY last_seen DESC) AS rn"
           "  FROM ai_sessions"
           ") WHERE is_active = 1 OR rn <= ? ORDER BY is_active DESC, last_seen DESC")

    def _query(self, cap=30):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(self.SQL, (cap,)).fetchall()
        finally:
            conn.close()

    def setUp(self):
        super().setUp()
        # One busy host: 120 running + 90 finished.
        batch = [_session(pid=p, started=f"2026-10-23T08:{p % 60:02d}:{p // 60:02d}+00:00")
                 for p in range(1000, 1120)]
        si.save_ai_sessions("busy", batch)
        for p in range(2000, 2090):
            si.save_ai_sessions("busy", batch + [_session(pid=p, started=f"2026-10-22T07:{p % 60:02d}:00+00:00")])
        si.save_ai_sessions("busy", batch)

    def test_every_active_session_is_returned(self):
        rows = self._query()
        active_in_db = len(self.rows("WHERE is_active = 1"))
        self.assertEqual(sum(1 for r in rows if r[1]), active_in_db)
        self.assertEqual(active_in_db, 120)

    def test_finished_sessions_are_capped(self):
        self.assertLessEqual(sum(1 for r in self._query() if not r[1]), 30)

    def test_badge_count_matches_returned_active(self):
        conn = sqlite3.connect(self.db_path)
        try:
            badge = conn.execute("SELECT count(*) FROM ai_sessions WHERE is_active=1").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(badge, sum(1 for r in self._query() if r[1]))


class TestCommentsBulk(unittest.TestCase):
    """Comments are drawn directly in the card, so they are loaded with one query."""

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        # The connection must be created by THE SAME module state_issues uses:
        # chromadb sometimes substitutes pysqlite3 and mixing both implementations breaks
        # row_factory ("Row() argument 1 must be sqlite3.Cursor").
        conn = si.sqlite3.connect(self.db_path)
        conn.execute('''CREATE TABLE issue_comments
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         problem_key TEXT NOT NULL, author TEXT, text TEXT,
                         created_at TEXT)''')
        conn.commit()
        conn.close()
        self._orig = si._get_conn
        si._get_conn = lambda: si.sqlite3.connect(self.db_path)

    def tearDown(self):
        si._get_conn = self._orig
        os.unlink(self.db_path)

    def _add(self, key, author, text, when):
        conn = si.sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO issue_comments (problem_key, author, text, created_at) "
                     "VALUES (?,?,?,?)", (key, author, text, when))
        conn.commit()
        conn.close()

    def test_groups_by_issue(self):
        self._add("A|1", "petr", "first", "2026-11-13T08:00:00")
        self._add("A|1", "jana", "second", "2026-11-13T09:00:00")
        self._add("B|2", "petr", "other", "2026-11-13T08:30:00")
        out = si.get_issue_comments_bulk()
        self.assertEqual(sorted(out), ["A|1", "B|2"])
        self.assertEqual([c["text"] for c in out["A|1"]], ["first", "second"])

    def test_empty_table_returns_empty_dict(self):
        self.assertEqual(si.get_issue_comments_bulk(), {})

    def test_limit_keeps_newest_in_chronological_order(self):
        for n in range(1, 6):
            self._add("A|1", "petr", f"k{n}", f"2026-11-13T0{n}:00:00")
        got = [c["text"] for c in si.get_issue_comments_bulk(limit_per_issue=3)["A|1"]]
        # The newest three, but still in bottom-up order.
        self.assertEqual(got, ["k3", "k4", "k5"])

    def test_limit_zero_returns_everything(self):
        for n in range(1, 4):
            self._add("A|1", "petr", f"k{n}", f"2026-11-13T0{n}:00:00")
        self.assertEqual(len(si.get_issue_comments_bulk(limit_per_issue=0)["A|1"]), 3)

    def test_broken_db_does_not_raise(self):
        si._get_conn = lambda: (_ for _ in ()).throw(si.sqlite3.OperationalError("nope"))
        self.assertEqual(si.get_issue_comments_bulk(), {})
