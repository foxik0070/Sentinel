"""The security channel does not close itself and has a permanent history.

Reason: "the attack stopped" is not "there was no attack". Previously it was enough for the source
to send OK and the issue was DELETED (mark_resolved deletes the row after archiving). The trace then
remained only in issue_history, which is in the same database and is pruned after 90 days.
"""
import json
import os
import tempfile
import threading
import unittest

from sentinel import config, state, state_issues


class TestDoesNotCloseItself(unittest.TestCase):
    def setUp(self):
        # A separate database per test. Without it, creating the issue depends on
        # where previous tests pointed DB_FILE — in the full suite the row
        # was then not created and the test failed on a missing log instead of the real thing.
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state._local = threading.local()
        state.init_db()

        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        state.DB_FILE = self._orig_db
        state._local = threading.local()
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        for cesta in (self._tmp.name, self._log):
            try:
                os.unlink(cesta)
            except OSError:
                pass

    def _create(self, key, channel):
        ok = state.save_problem(key, {
            "status": "WARNING",
            "channel_type": channel,
            "host": "test-host",
            "last_line": "something suspicious",
            "plugin_name": "test_check",
            "details": {},
        })
        self.assertTrue(ok, f"issue {key} was not created, the test would measure something else")

    def test_security_stays_active(self):
        key = "AGENT|test-host|security_check"
        self._create(key, "security")
        self.assertTrue(state.mark_security_cleared(key, message="no longer visible"))

        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT status, cleared_at FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row, "the security issue was deleted, it should not be")
        self.assertIsNotNone(row[1], "cleared_at was not set")

    def test_ordinary_channel_closes_as_before(self):
        key = "AGENT|test-host|ordinary_check"
        self._create(key, "agent")
        state.mark_resolved(key, reason="agent_report_ok")
        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT 1 FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        self.assertIsNone(row, "an ordinary channel should still close automatically")

    def test_repeated_marking_writes_no_duplicate(self):
        key = "AGENT|test-host|security_repeat"
        self._create(key, "security")
        state.mark_security_cleared(key)
        state.mark_security_cleared(key)
        lines = [json.loads(r) for r in open(self._log, encoding="utf-8")
                 if r.strip()]
        cleared = [r for r in lines if r["event"] == "cleared" and r["key"] == key]
        self.assertEqual(len(cleared), 1, f"cleared was written more than once: {cleared}")


class TestPermanentHistory(unittest.TestCase):
    def setUp(self):
        # A separate database per test. Without it, creating the issue depends on
        # where previous tests pointed DB_FILE — in the full suite the row
        # was then not created and the test failed on a missing log instead of the real thing.
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state._local = threading.local()
        state.init_db()

        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        state.DB_FILE = self._orig_db
        state._local = threading.local()
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        for cesta in (self._tmp.name, self._log):
            try:
                os.unlink(cesta)
            except OSError:
                pass

    def test_writes_one_json_line(self):
        self.assertTrue(state.log_security_event(
            "KEY|1", "new", host="h1", message="message", channel="security"))
        lines = [r for r in open(self._log, encoding="utf-8") if r.strip()]
        self.assertEqual(len(lines), 1)
        z = json.loads(lines[0])
        self.assertEqual(z["event"], "new")
        self.assertEqual(z["host"], "h1")
        self.assertIn("ts", z)

    def test_history_survives_issue_deletion(self):
        """The core requirement: the trace must not disappear with the issue."""
        key = "AGENT|test-host|security_deletion"
        state.save_problem(key, {
            "status": "CRITICAL", "channel_type": "security",
            "host": "test-host", "last_line": "serious finding",
            "plugin_name": "test_check", "details": {},
        })
        state.mark_resolved(key, reason="manual", resolved_by="clovek")

        conn = state._get_conn()
        try:
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM problems WHERE key=?", (key,)).fetchone())
        finally:
            conn.close()

        lines = [json.loads(r) for r in open(self._log, encoding="utf-8")
                 if r.strip()]
        resolved = [r for r in lines if r["key"] == key and r["event"] == "resolved"]
        self.assertEqual(len(resolved), 1,
                         "closing of the security finding was not written to history")
        self.assertEqual(resolved[0].get("actor"), "clovek")

    def test_unwritable_path_does_not_crash(self):
        """A write failure must not break ingest — False is returned."""
        config.SECURITY_LOG_FILE = "/proc/cannot/write/security.log"
        self.assertFalse(state.log_security_event("KEY|2", "new"))


class TestAutomaticInterventionRecord(unittest.TestCase):
    """A playbook intervention must be traceable even outside the issue.

    A locked-out user calls support, and support needs to know what happened
    and how to undo it. The issue may meanwhile be closed or deleted, so the
    intervention goes to the permanent history separately, with a link to the undo script.

    This is a SOURCE check, not runtime behaviour: the whole ingest path requires
    a registered agent and authentication, which is disproportionate for this claim.
    """

    def setUp(self):
        import os
        self.src = open(os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "sentinel", "routes", "agents.py"), encoding="utf-8").read()

    def test_intervention_is_recorded_as_own_event(self):
        self.assertIn("'auto_response'", self.src)
        chunk = self.src[self.src.index("_ar = alert.get(\"auto_response\")"):]
        chunk = chunk[:chunk.index("state.log_security_event(\n                            unique_key, 'new'")]
        self.assertIn("log_security_event", chunk,
                      "a performed intervention is not written to the permanent history")
        for field in ('"playbook"', '"trigger"', '"user"', '"steps"', '"undo"'):
            self.assertIn(field, chunk, f"record is missing {field}")

    def test_refused_intervention_is_recorded_too(self):
        """Why there was NO intervention is just as important in an investigation."""
        self.assertIn("auto_response_refused", self.src)


class TestRepeatSuppression(unittest.TestCase):
    """Repeated confirmation of the same finding must not flood the permanent history.

    Without suppression every source cycle wrote another line about the same finding:
    on one instance that was 6,354 of 6,373 records, so creation, going quiet
    and closing drowned in it.
    """

    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log
        state_issues._SECURITY_REPEAT_LAST.clear()

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        state_issues._SECURITY_REPEAT_LAST.clear()
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _lines(self):
        try:
            return [json.loads(r) for r in open(self._log, encoding="utf-8") if r.strip()]
        except FileNotFoundError:
            return []

    def test_identical_repeat_written_once(self):
        for _ in range(50):
            state.log_security_event("K|1", "repeat", message="still the same")
        self.assertEqual(len(self._lines()), 1,
                         "the repeat was written more than once")

    def test_text_change_is_written(self):
        state.log_security_event("K|1", "repeat", message="first")
        state.log_security_event("K|1", "repeat", message="second")
        self.assertEqual(len(self._lines()), 2)

    def test_written_after_interval_elapses(self):
        state.log_security_event("K|1", "repeat", message="same")
        # move the time of the last write into the past
        txt, _ = state_issues._SECURITY_REPEAT_LAST["K|1"]
        state_issues._SECURITY_REPEAT_LAST["K|1"] = (txt, 0)
        state.log_security_event("K|1", "repeat", message="same")
        self.assertEqual(len(self._lines()), 2)

    def test_other_events_not_suppressed(self):
        """Creation, going quiet and closing must always pass."""
        for ev in ("new", "cleared", "resolved", "auto_response"):
            state.log_security_event("K|1", ev, message="same")
            state.log_security_event("K|1", ev, message="same")
        self.assertEqual(len(self._lines()), 8)

    def test_different_keys_do_not_suppress_each_other(self):
        state.log_security_event("K|1", "repeat", message="same")
        state.log_security_event("K|2", "repeat", message="same")
        self.assertEqual(len(self._lines()), 2)


if __name__ == "__main__":
    unittest.main()
