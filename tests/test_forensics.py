"""Forensic timeline and reading the permanent security history."""
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import config, state, state_base, state_forensics

# A unique host name: the database is shared with other tests, so exact
# counts over the whole table would depend on test order. We therefore assert only
# about our own rows.
HOST = "forensic-test-host"


def _reset_conn_cache():
    state_base._local = threading.local()


def _now_iso(hours_ago=0):
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()


class TestTimeline(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        _reset_conn_cache()
        state.init_db()
        conn = state._get_conn()
        try:
            conn.execute(
                "INSERT INTO root_audit (server, ip, connected_at, is_active, tty, origin)"
                " VALUES (?,?,?,?,?,?)",
                (HOST, "10.0.0.9", _now_iso(1), 1, "pts/0", "ssh"))
            conn.execute(
                "INSERT INTO issue_history (key, channel_type, host, plugin_name,"
                " last_line, first_seen, last_seen, resolved_at, resolve_reason, resolved_by)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (f"AGENT|{HOST}|sec", "security", HOST, "sec_check",
                 "suspicious activity", _now_iso(3), _now_iso(2), _now_iso(2), "manual", "human"))
            conn.execute(
                "INSERT INTO user_audit (username, auth_source, first_seen, last_login,"
                " last_ip, login_count, online_seconds) VALUES (?,?,?,?,?,?,?)",
                ("someone", "ldap", _now_iso(50), _now_iso(2), "10.0.0.5", 3, 100))
            conn.commit()
        finally:
            conn.close()

    def tearDown(self):
        state.DB_FILE = self._orig_db
        _reset_conn_cache()
        os.unlink(self._tmp.name)

    def test_merges_multiple_sources_chronologically(self):
        timeline = state_forensics.forensic_timeline(hours=24)
        timeline = [u for u in timeline if u["host"] in (HOST, "")]
        sources = {u["source"] for u in timeline}
        self.assertIn("root", sources)
        self.assertIn("issues", sources)
        self.assertIn("logins", sources)
        times = [u["ts"] for u in timeline]
        self.assertEqual(times, sorted(times, reverse=True),
                         "timeline is not sorted newest first")

    def test_filter_by_host(self):
        timeline = state_forensics.forensic_timeline(host=HOST, hours=24)
        for u in timeline:
            if u["source"] in ("root", "issues"):
                self.assertEqual(u["host"], HOST)
        self.assertEqual(state_forensics.forensic_timeline(host="other", hours=24,
                                                           sources=("root",)), [])

    def test_window_excludes_old(self):
        """An event 2 h old must not be in a one-hour window."""
        timeline = state_forensics.forensic_timeline(host=HOST, hours=1,
                                                sources=("issues",))
        self.assertEqual(timeline, [])

    def test_source_selection(self):
        timeline = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("root",))
        self.assertTrue(timeline)
        self.assertEqual({u["source"] for u in timeline}, {"root"})

    def test_security_issue_has_higher_severity(self):
        timeline = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("issues",))
        self.assertEqual(timeline[0]["severity"], "warning",
                         "a closed security issue should be distinguished")

    def test_ongoing_root_session_is_marked(self):
        timeline = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("root",))
        self.assertIn("TRVA", timeline[0]["detail"])

    def test_summary_counts_by_source(self):
        s = state_forensics.forensic_summary(host=HOST, hours=24)
        self.assertEqual(s["counts"].get("root"), 1)
        self.assertEqual(s["counts"].get("issues"), 1)


class TestReadingSecurityHistory(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _write(self, items):
        with open(self._log, "w", encoding="utf-8") as f:
            for p in items:
                f.write(json.dumps(p) + "\n")

    def test_missing_file_does_not_crash(self):
        v = state_forensics.read_security_log()
        self.assertFalse(v["exists"])
        self.assertEqual(v["events"], [])

    def test_reads_from_end(self):
        self._write([{"event": "new", "key": f"K{i}", "host": "h"} for i in range(5)])
        v = state_forensics.read_security_log(limit=2)
        self.assertEqual([e["key"] for e in v["events"]], ["K4", "K3"])
        self.assertEqual(v["total_lines"], 5)

    def test_filters(self):
        self._write([
            {"event": "new", "key": "A", "host": "h1"},
            {"event": "cleared", "key": "B", "host": "h2"},
            {"event": "new", "key": "C", "host": "h2"},
        ])
        self.assertEqual(
            [e["key"] for e in state_forensics.read_security_log(host="h2")["events"]],
            ["C", "B"])
        self.assertEqual(
            [e["key"] for e in state_forensics.read_security_log(event="new")["events"]],
            ["C", "A"])

    def test_corrupt_line_is_skipped(self):
        with open(self._log, "w", encoding="utf-8") as f:
            f.write('{"event":"new","key":"A"}\n')
            f.write('this is not json\n')
            f.write('{"event":"new","key":"B"}\n')
        v = state_forensics.read_security_log()
        self.assertEqual([e["key"] for e in v["events"]], ["B", "A"])


if __name__ == "__main__":
    unittest.main()


class TestAutomaticResponses(unittest.TestCase):
    """Playbook interventions, both performed and refused.

    In dry_run mode a refused intervention is the ONLY record of what would have
    happened — if the view discarded it, dry_run would be useless.
    """

    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _write(self, items):
        with open(self._log, "w", encoding="utf-8") as f:
            for p in items:
                f.write(json.dumps(p) + "\n")

    def test_performed_intervention(self):
        self._write([{"ts": _now_iso(), "event": "auto_response", "key": "K1",
                      "host": "h1", "user": "testuser", "playbook": "compromised_account",
                      "trigger": "persistence:authorized_keys",
                      "steps": ["lock_shell"], "undo": "/var/lib/sentinel/unlock.sh",
                      "message": "intervention"}])
        v = state_forensics.auto_responses()
        self.assertEqual(v['count'], 1)
        z = v['items'][0]
        self.assertTrue(z['executed'])
        self.assertEqual(z['user'], 'testuser')
        self.assertIn('unlock', z['undo'])

    def test_refused_intervention_is_shown(self):
        self._write([{"ts": _now_iso(), "event": "repeat", "key": "K1", "host": "h1",
                      "message": "finding", "auto_response_refused": "dry_run mode"}])
        v = state_forensics.auto_responses()
        self.assertEqual(v['count'], 1)
        self.assertFalse(v['items'][0]['executed'])
        self.assertIn('dry_run', v['items'][0]['refused'])

    def test_refused_shows_what_would_happen(self):
        """In dry_run it is the only record of what the intervention would do.

        Without the account and steps the view would only show "nothing happened",
        which is exactly the information that is useless.
        """
        self._write([{
            "ts": _now_iso(), "event": "repeat", "key": "K1", "host": "h1",
            "message": "keys of account testuser changed",
            "auto_response_refused": "dry_run mode, nothing is run",
            "auto_response_plan": {
                "playbook": "compromised_account",
                "trigger": "persistence:authorized_keys",
                "user": "testuser",
                "steps": ["lock_shell", "kill_user_processes"],
                "would": ["lock_shell", "kill_user_processes"],
                "skipped": ["no active session, nothing to block"],
            }}])
        z = state_forensics.auto_responses()['items'][0]
        self.assertEqual(z['user'], 'testuser')
        self.assertEqual(z['trigger'], 'persistence:authorized_keys')
        self.assertIn('lock_shell', z['steps'])
        self.assertTrue(z['skipped'])
        self.assertIn('keys of account', z['detail'], 'the finding itself is missing')

    def test_refused_without_plan_does_not_crash(self):
        """Older records do not contain a plan."""
        self._write([{"ts": _now_iso(), "event": "repeat", "key": "K1", "host": "h1",
                      "auto_response_refused": "dry_run mode"}])
        z = state_forensics.auto_responses()['items'][0]
        self.assertIsNone(z['user'])
        self.assertEqual(z['steps'], [])

    def test_ordinary_records_are_not_mixed_in(self):
        self._write([{"ts": _now_iso(), "event": "new", "key": "K1", "host": "h1",
                      "message": "finding"}])
        self.assertEqual(state_forensics.auto_responses()['count'], 0)

    def test_filter_by_host(self):
        self._write([
            {"ts": _now_iso(), "event": "auto_response", "key": "K1", "host": "h1"},
            {"ts": _now_iso(), "event": "auto_response", "key": "K2", "host": "h2"},
        ])
        self.assertEqual(state_forensics.auto_responses(host='h2')['count'], 1)


class TestSearchAcross(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log
        with open(self._log, "w", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _now_iso(), "event": "new", "key": "K1",
                                "host": "searched-host", "message": "finding"}) + "\n")

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def test_finds_in_security_history(self):
        v = state_forensics.search_all('searched-host')
        self.assertGreaterEqual(v['total'], 1)
        self.assertIn('seclog', v['sources'])

    def test_empty_query_does_not_search(self):
        v = state_forensics.search_all('')
        self.assertEqual(v['total'], 0)
        self.assertEqual(v['sources'], {})

    def test_not_found(self):
        self.assertEqual(state_forensics.search_all('something-nonexistent')['total'], 0)

    def test_case_insensitive(self):
        self.assertGreaterEqual(state_forensics.search_all('SEARCHED-HOST')['total'], 1)


class TestIncidentExport(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def test_contains_all_parts(self):
        b = state_forensics.incident_bundle(hours=24)
        for k in ('generated', 'window_hours', 'host', 'summary',
                  'timeline', 'security_log', 'auto_responses'):
            self.assertIn(k, b, f"export is missing {k}")

    def test_summary_counts(self):
        b = state_forensics.incident_bundle(hours=24)
        self.assertIn('timeline_events', b['summary'])
        self.assertIn('by_source', b['summary'])

    def test_is_serializable(self):
        """The export goes straight to a file, so it must be convertible to JSON."""
        json.dumps(state_forensics.incident_bundle(hours=1), ensure_ascii=False)
