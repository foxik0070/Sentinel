"""History of sent notifications."""
import base64
import os
import threading
import unittest
from unittest import mock

from sentinel import config, notify_log, state


class TestNotifyLog(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()

    def tearDown(self):
        log = os.path.splitext(self.tmp.name)[0] + "_notify_log.db"
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)
        if os.path.exists(log):
            os.unlink(log)

    def test_success_and_failure_are_recorded(self):
        ok = notify_log.wrap_logged(lambda t, b: None, "eva", "email", "incident", "infra", "medium")
        ok("Temperature — host1", "Temperature on host1 is 67 °C")
        failing = notify_log.wrap_logged(mock.Mock(side_effect=RuntimeError("SMTP down")), "eva", "email", "digest", "", "")
        with self.assertRaises(RuntimeError):
            failing("Daily digest", "x")
        r = notify_log.list_entries()
        self.assertEqual([(x["kind"], x["ok"]) for x in r], [("digest", 0), ("incident", 1)])
        self.assertEqual(r[0]["error"], "SMTP down")
        self.assertEqual(r[1]["title"], "Temperature — host1")

    def test_admin_sees_only_self_and_instance(self):
        for u in ("eva", "bob", "*"):
            notify_log.record_notification(u, "email", "incident", "infra", "low", "t-" + u, "b", True)
        self.assertEqual({x["username"] for x in notify_log.list_entries("eva")}, {"eva", "*"})
        self.assertEqual(len(notify_log.list_entries(None)), 3)
        self.assertEqual(len(notify_log.list_entries(None, errors_only=True)), 0)

    def test_notifier_records_personal_target(self):
        from sentinel import notifier, user_notify
        sent = []
        target = ("eva", "email", lambda t, b: sent.append(t))
        with mock.patch.object(user_notify, "recipients", return_value=[target]), \
             mock.patch.object(user_notify, "add_to_digest"), \
             mock.patch.object(notifier, "_send_to_target", side_effect=lambda c, fn, t, b, s: fn(t, b) or True):
            notifier.notify("K|host1|x", "infra", "host1", "System reboot required.", severity="medium",
                            title="Restart — host1")
        self.assertEqual(sent, ["Restart — host1"])
        self.assertEqual(notify_log.list_entries("eva")[0]["target"], "email")
