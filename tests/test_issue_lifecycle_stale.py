"""
Tests: an issue must not hang around once it no longer applies.

Covers three paths by which invalid issues got into the UI:
  1. a detector reports recovery (status=resolved) — previously it was stored as active
  2. details JSON overrode the columns — last_seen in the UI and for the stale TTL was foreign
  3. a restart replayed the log tail — a long-resolved issue rose again with a fresh time

Run:
    python -m pytest tests/test_issue_lifecycle_stale.py -v
    python -m unittest tests.test_issue_lifecycle_stale -v
"""
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone, timedelta

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import api, config, state, watcher


import contextlib


@contextlib.contextmanager
def _snapshot_patterns(patterns):
    """Temporarily sets config.SNAPSHOT_LOGS and regenerates the watcher regexes."""
    orig = getattr(config, 'SNAPSHOT_LOGS', [])
    config.SNAPSHOT_LOGS = patterns
    watcher.compile_patterns()
    try:
        yield
    finally:
        config.SNAPSHOT_LOGS = orig
        watcher.compile_patterns()


def _data(msg="Test message", channel="general", plugin="test_plugin", **extra):
    d = {
        "last_line": msg,
        "channel_type": channel,
        "plugin_name": plugin,
        "host": "test-host",
    }
    d.update(extra)
    return d


class _DBTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name  # _db_file() reads the override from here
        state._local = threading.local()
        state.init_db()

    def tearDown(self):
        state.DB_FILE = self._orig_db
        os.unlink(self._tmp.name)


class TestDetectorRecovery(_DBTestCase):
    """report_problem(status='resolved') must close the issue, not store it as active."""

    def test_resolved_status_closes_issue(self):
        key = "PERF|WIN|testpc|CPU"
        api.report_problem(key, _data("CPU 95.0%", plugin="detector_windows"))
        self.assertIsNotNone(state.get_problem(key), "setup: the issue should be active")

        api.report_problem(key, {'status': 'resolved', 'last_seen':
                                 datetime.now(timezone.utc).isoformat()})
        self.assertIsNone(state.get_problem(key),
                          "a recovery reported by the detector must remove the issue")

    def test_resolved_payload_without_last_line_still_closes(self):
        """A recovery payload has no last_line — save_problem used to drop it silently."""
        key = "PERF|WIN|testpc|RAM"
        api.report_problem(key, _data("RAM 95.0%", plugin="detector_windows"))
        api.report_problem(key, {'status': 'resolved'})
        self.assertIsNone(state.get_problem(key))

    def test_resolved_is_archived_with_reason(self):
        key = "PERF|WIN|testpc|DISK|C:"
        api.report_problem(key, _data("Disk C: 98%", plugin="detector_windows"))
        api.report_problem(key, {'status': 'resolved'})
        conn = state._get_conn()
        row = conn.execute(
            "SELECT resolve_reason FROM issue_history WHERE key=?", (key,)
        ).fetchone()
        conn.close()
        self.assertIsNotNone(row, "a resolved issue must remain in history")
        self.assertEqual(row[0], 'detector_ok')

    def test_resolve_of_unknown_key_is_noop(self):
        api.report_problem("NONEXISTENT|X", {'status': 'resolved'})
        self.assertIsNone(state.get_problem("NONEXISTENT|X"))

    def test_active_status_still_creates_issue(self):
        """Regression: an ordinary report must not be broken by the new branch."""
        api.report_problem("SEC|X|abc", _data("Failed password"))
        self.assertIsNotNone(state.get_problem("SEC|X|abc"))


class TestAuthoritativeColumns(_DBTestCase):
    """Columns in problems override details JSON — otherwise the UI shows a foreign time."""

    def test_details_last_seen_does_not_override_column(self):
        stale = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        api.report_problem("K|1", _data("message", last_seen=stale))
        prob = state.get_problem("K|1")
        self.assertNotEqual(prob['last_seen'], stale,
                            "last_seen from the detector payload must not override the real storage time")

    def test_details_status_does_not_override_column(self):
        api.report_problem("K|2", _data("message"))
        state.acknowledge_issue("K|2", "tester")
        prob = state.get_problem("K|2")
        self.assertEqual(prob['status'], 'acknowledged')

    def test_active_issues_uses_same_merge(self):
        stale = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        api.report_problem("K|3", _data("message", last_seen=stale))
        issue = next(i for i in state.get_active_issues() if i['key'] == "K|3")
        self.assertNotEqual(issue['last_seen'], stale)

    def test_non_authoritative_details_field_survives(self):
        """cluster/log_file from the payload must not be lost — there is no column for them."""
        api.report_problem("K|4", _data("message", cluster="CLUSTER-A"))
        self.assertEqual(state.get_problem("K|4").get('cluster'), "CLUSTER-A")


class TestStaleResolveUsesRealTime(_DBTestCase):
    """The stale sweep computes age from the column, not from the detector payload."""

    def _age_issue(self, key, hours):
        old = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        conn = state._get_conn()
        conn.execute("UPDATE problems SET last_seen=? WHERE key=?", (old, key))
        conn.commit()
        conn.close()

    def test_old_issue_is_resolved(self):
        api.report_problem("OLD|1", _data("ancient message", plugin="detector_who"))
        self._age_issue("OLD|1", 200)
        state.resolve_stale_problems()
        self.assertIsNone(state.get_problem("OLD|1"),
                          "an issue older than the TTL must disappear")

    def test_fresh_issue_survives(self):
        api.report_problem("FRESH|1", _data("fresh message"))
        state.resolve_stale_problems()
        self.assertIsNotNone(state.get_problem("FRESH|1"))

    def test_future_last_seen_in_details_does_not_shield_issue(self):
        """A payload with a time in the future used to make the issue immune to the sweep."""
        future = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
        api.report_problem("OLD|2", _data("message", last_seen=future))
        self._age_issue("OLD|2", 200)
        state.resolve_stale_problems()
        self.assertIsNone(state.get_problem("OLD|2"))


class TestAckAndSnoozeSurviveRedetection(_DBTestCase):
    """Re-detection must not cancel acknowledgement or snooze."""

    def test_snooze_survives_redetection(self):
        api.report_problem("S|1", _data("repeating message"))
        state.snooze_problem("S|1", 24)
        api.report_problem("S|1", _data("repeating message"))
        conn = state._get_conn()
        row = conn.execute("SELECT snoozed_until FROM problems WHERE key='S|1'").fetchone()
        conn.close()
        self.assertIsNotNone(row[0], "snooze must not be reset by the next detection")

    def test_ack_survives_redetection(self):
        api.report_problem("A|1", _data("repeating message"))
        state.acknowledge_issue("A|1", "tester")
        api.report_problem("A|1", _data("repeating message"))
        self.assertEqual(state.get_problem("A|1")['status'], 'acknowledged')

    def test_redetection_of_acked_issue_bumps_occurrence(self):
        api.report_problem("A|2", _data("repeating message"))
        state.acknowledge_issue("A|2", "tester")
        api.report_problem("A|2", _data("repeating message"))
        self.assertEqual(state.get_problem("A|2")['occurrence_count'], 2)


class TestSnapshotDispatch(unittest.TestCase):
    """A snapshot must be dispatched even when the file size is unchanged.

    Reproduction: `: > t1.log` + appending content of the same length → the size
    matches the stored position → previously it returned without dispatch, the detector's
    process() was not called and its resolve branch never cleaned up the issue.
    """

    def setUp(self):
        self._logdir = tempfile.mkdtemp()
        self._log = os.path.join(self._logdir, "t1.log")
        self._dispatched = []

    def _rewrite(self, text):
        with open(self._log, "w") as f:
            f.write(text)

    def _fire(self, handler):
        handler._process_event(self._log, False, is_new_file=False)

    def _handler(self):
        h = watcher.LogHandler()
        import sentinel.plugin_manager as pm
        self._orig_dispatch = pm.dispatch
        pm.dispatch = lambda path, lines: self._dispatched.append(lines)
        self.addCleanup(lambda: setattr(pm, 'dispatch', self._orig_dispatch))
        return h

    def test_same_size_rewrite_is_dispatched(self):
        h = self._handler()
        with _snapshot_patterns(["t1.log"]):
            self._rewrite("T1_TEMP: 11.7C\n")
            self._fire(h)
            self._rewrite("T1_TEMP: 11.8C\n")   # same length
            self._fire(h)
        self.assertEqual(len(self._dispatched), 2,
                         "a snapshot must be dispatched even without a size change")
        self.assertEqual(self._dispatched[1], ["T1_TEMP: 11.8C\n"])

    def test_snapshot_always_read_whole(self):
        h = self._handler()
        with _snapshot_patterns(["t1.log"]):
            self._rewrite("T1_TEMP: 18.7C\nT1_ALARM WARN: 18.7C\n")
            self._fire(h)
            self._rewrite("T1_TEMP: 11.7C\n")   # the alarm disappeared
            self._fire(h)
        self.assertEqual(self._dispatched[1], ["T1_TEMP: 11.7C\n"],
                         "a snapshot is read whole, not just the increment")

    def test_non_snapshot_keeps_incremental_behaviour(self):
        """Regression: an ordinary log must not start being read whole over and over."""
        h = self._handler()
        with _snapshot_patterns([]):
            self._rewrite("line 1\n")
            self._fire(h)
            with open(self._log, "a") as f:
                f.write("line 2\n")
            self._fire(h)
        self.assertEqual(self._dispatched[1], ["line 2\n"])

    def test_non_snapshot_same_size_is_skipped(self):
        h = self._handler()
        with _snapshot_patterns([]):
            self._rewrite("line 1\n")
            self._fire(h)
            before = len(self._dispatched)
            self._fire(h)
        self.assertEqual(len(self._dispatched), before,
                         "an ordinary log without a size change should not be read")


class TestMissingCountPersisted(_DBTestCase):
    """Detectors use it to count 'how many times in a row it is missing' — it must persist in the DB."""

    def test_missing_count_saved(self):
        api.report_problem("M|1", _data("message", missing_count=2))
        self.assertEqual(state.get_problem("M|1")['missing_count'], 2)

    def test_missing_count_survives_report_without_it(self):
        """A report without missing_count must not reset the reconcile counter."""
        api.report_problem("M|2", _data("message", missing_count=2))
        api.report_problem("M|2", _data("message"))
        self.assertEqual(state.get_problem("M|2")['missing_count'], 2)

    def test_missing_count_can_be_reset(self):
        api.report_problem("M|3", _data("message", missing_count=2))
        api.report_problem("M|3", _data("message", missing_count=0))
        self.assertEqual(state.get_problem("M|3")['missing_count'], 0)

    def test_new_issue_defaults_to_zero(self):
        api.report_problem("M|4", _data("message"))
        self.assertEqual(state.get_problem("M|4")['missing_count'], 0)

    def test_counter_roundtrip_via_active_issues(self):
        """Exactly the detector_sv3 loop: read the issue, increment, store, read back."""
        api.report_problem("M|5", _data("message"))
        issue = next(i for i in state.get_active_issues() if i['key'] == "M|5")
        issue['missing_count'] = issue.get('missing_count', 0) + 1
        api.report_problem("M|5", issue)
        again = next(i for i in state.get_active_issues() if i['key'] == "M|5")
        self.assertEqual(again['missing_count'], 1)


class TestStableKeyHash(unittest.TestCase):
    """The issue key must survive a process restart."""

    def test_stable_across_calls(self):
        line = "root pts/0 2026-08-07 11:30"
        self.assertEqual(api.stable_key_hash(line), api.stable_key_hash(line))

    def test_known_value(self):
        """A fixed value — changing the algorithm would orphan all existing issues."""
        self.assertEqual(api.stable_key_hash("abc"), "a9993e364706")

    def test_different_input_differs(self):
        self.assertNotEqual(api.stable_key_hash("a"), api.stable_key_hash("b"))

    def test_non_ascii_does_not_raise(self):
        self.assertTrue(api.stable_key_hash("Temperature 18.7°C too high"))


class TestActiveKeysByPrefix(_DBTestCase):
    """Snapshot detectors need to know what to clean up."""

    def test_returns_only_matching_prefix(self):
        api.report_problem("ROOT_LOGIN|INFRA|aaa", _data("root session a"))
        api.report_problem("ROOT_LOGIN|INFRA|bbb", _data("root session b"))
        api.report_problem("SEC|INFRA|ccc", _data("other channel"))
        keys = set(api.get_active_keys("ROOT_LOGIN|INFRA|"))
        self.assertEqual(keys, {"ROOT_LOGIN|INFRA|aaa", "ROOT_LOGIN|INFRA|bbb"})

    def test_includes_snoozed(self):
        """A snoozed issue is still active — the snapshot must be able to clean it up."""
        api.report_problem("ROOT_LOGIN|INFRA|ddd", _data("root session d"))
        state.snooze_problem("ROOT_LOGIN|INFRA|ddd", 24)
        self.assertIn("ROOT_LOGIN|INFRA|ddd", api.get_active_keys("ROOT_LOGIN|INFRA|"))

    def test_empty_when_nothing_matches(self):
        self.assertEqual(api.get_active_keys("NOTHING|"), [])


class TestWatcherOffsets(_DBTestCase):
    """Log positions survive a restart — otherwise the tail is replayed again."""

    def setUp(self):
        super().setUp()
        self._logdir = tempfile.mkdtemp()
        self._log = os.path.join(self._logdir, "test.log")

    def _write(self, text, mode="w"):
        with open(self._log, mode) as f:
            f.write(text)

    def test_unseen_file_is_not_replayed(self):
        self._write("old message 1\nold message 2\n")
        lines, offset = watcher.read_new_lines(self._log, None)
        self.assertEqual(lines, [], "log history must not be reported as a current problem")
        self.assertEqual(offset, os.path.getsize(self._log))

    def test_only_new_lines_returned(self):
        self._write("old\n")
        _, offset = watcher.read_new_lines(self._log, None)
        self._write("new\n", mode="a")
        lines, new_offset = watcher.read_new_lines(self._log, offset)
        self.assertEqual(lines, ["new\n"])
        self.assertEqual(new_offset, os.path.getsize(self._log))

    def test_nothing_new_returns_empty(self):
        self._write("line\n")
        _, offset = watcher.read_new_lines(self._log, None)
        lines, _ = watcher.read_new_lines(self._log, offset)
        self.assertEqual(lines, [])

    def test_rotation_reads_from_start(self):
        """The file shrank = rotation/snapshot rewrite → read it whole."""
        self._write("long original content, many extra bytes\n")
        _, offset = watcher.read_new_lines(self._log, None)
        self._write("short\n")
        lines, _ = watcher.read_new_lines(self._log, offset)
        self.assertEqual(lines, ["short\n"])

    def test_offsets_roundtrip_through_db(self):
        self._write("obsah\n")
        watcher.save_offsets({self._log: 42})
        self.assertEqual(watcher.load_offsets().get(self._log), 42)

    def test_offsets_forget_deleted_files(self):
        watcher.save_offsets({self._log: 1, "/nonexistent/x.log": 2})
        self.assertNotIn("/nonexistent/x.log", watcher.load_offsets())

    def test_corrupt_offsets_do_not_raise(self):
        state.set_setting(watcher.OFFSETS_SETTING, "{this is not JSON")
        self.assertEqual(watcher.load_offsets(), {})

    def test_max_lines_caps_burst(self):
        self._write("".join(f"line {n}\n" for n in range(500)))
        lines, _ = watcher.read_new_lines(self._log, 0, max_lines=200)
        self.assertEqual(len(lines), 200)

    def test_seed_unknown_file_starts_at_end(self):
        """A new file without a stored position = no history replay."""
        self._write("historie\n")
        self.assertEqual(watcher.seed_positions(self._logdir)[self._log],
                         os.path.getsize(self._log))

    def test_seed_uses_saved_offset(self):
        self._write("aaa\nbbb\n")
        watcher.save_offsets({self._log: 4})
        self.assertEqual(watcher.seed_positions(self._logdir)[self._log], 4)

    def test_seed_snapshot_starts_at_zero(self):
        """A snapshot carries the current state — after start it is read whole, not from the end."""
        self._write("T1_TEMP: 11.7C\n")
        with _snapshot_patterns(["test.log"]):
            self.assertEqual(watcher.seed_positions(self._logdir)[self._log], 0)

    def test_snapshot_read_ignores_missing_offset(self):
        self._write("T1_ALARM WARN: 18.7C\n")
        with _snapshot_patterns(["test.log"]):
            lines, _ = watcher.read_new_lines(self._log, None)
        self.assertEqual(lines, ["T1_ALARM WARN: 18.7C\n"])

    def test_seed_ignores_non_log_files(self):
        self._write("x\n")
        with open(os.path.join(self._logdir, "note.txt"), "w") as f:
            f.write("y\n")
        self.assertEqual(list(watcher.seed_positions(self._logdir)), [self._log])


if __name__ == '__main__':
    unittest.main()
