"""Autonomous response: without enabling it in the config nothing runs and it is
not in the menu; reports about updates -> an update batch, one message for all
servers in the "autonomy" notification category."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import autonomy, config, notifier, state, user_notify  # noqa: E402


class _DB(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        autonomy._queue.clear(); autonomy._batch_timer = None
        self._p = [patch.object(config, "AUTONOMY_ENABLED", True),
                   patch.object(config, "AUTONOMY_UPDATES", {"enabled": True, "exclude_hosts": ["hyper*"],
                                                             "cooldown_hours": 6, "max_hosts_per_run": 10})]
        for p in self._p: p.start()

    def tearDown(self):
        for p in self._p: p.stop()
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)


class TestEnabling(unittest.TestCase):
    def test_disabled_plans_nothing(self):
        with patch.object(config, "AUTONOMY_ENABLED", False), \
             patch.object(config, "AUTONOMY_UPDATES", {"enabled": True}):
            self.assertFalse(autonomy.schedule_update("dns1"))

    def test_report_recognition(self):
        self.assertTrue(autonomy.is_update_finding("SEC_UPDATE|dns1", "audit_detector"))
        self.assertTrue(autonomy.is_update_finding("AGENT|rpi|x", "agent_security_vulnerability_scan"))
        self.assertFalse(autonomy.is_update_finding("PORTS|rpi", "port_detector"))

    def test_menu_only_when_enabled(self):
        with open(os.path.join(_ROOT, "sentinel", "templates", "index.html"), encoding="utf-8") as f:
            src = f.read()
        i = src.index('id="autonomy-btn"')
        self.assertIn("{% if autonomy_enabled", src[i - 200:i])
        j = src.index('id="pending-actions-btn"')
        self.assertIn("{% if ai_proposals_enabled %}", src[j - 120:j])

    def test_one_off_fix_only_with_autonomy(self):
        import glob
        src = "".join(open(f, encoding="utf-8").read()
                      for f in sorted(glob.glob(os.path.join(_ROOT, "sentinel", "state_issues*.py"))))
        self.assertIn("if not getattr(config, 'AUTONOMY_ENABLED', False):\n            _plugin_name = ''", src)

    def test_summary_parsing(self):
        r = autonomy._parse_summary("...\n12 upgraded, 0 newly installed\nSENTINEL_UPDATE status=ok upgraded=12 reboot=yes pm=apt\n")
        self.assertEqual((r["status"], r["upgraded"], r["reboot"], r["pm"]), ("ok", 12, True, "apt"))
        self.assertEqual(autonomy._parse_summary("SSH Timeout")["status"], "unknown")

    def test_autonomy_category(self):
        self.assertIn("autonomy", user_notify.CATEGORIES)
        s = user_notify._normalize({"categories": ["autonomy"]})
        self.assertTrue(user_notify.wants_incident(s, "admin", "autonomy", "medium", "rpi"))


class TestBatch(_DB):
    def test_exclusions_and_cooldown(self):
        with patch.object(autonomy.threading, "Timer"):
            self.assertFalse(autonomy.schedule_update("hyper02"))
            self.assertTrue(autonomy.schedule_update("dns1"))
        autonomy.write_log("update", "git1", autonomy.UPDATE_CMD, True)
        with patch.object(autonomy.threading, "Timer"):
            self.assertFalse(autonomy.schedule_update("git1"), "a freshly updated host waits for the cooldown")

    def test_one_message_for_all(self):
        with patch.object(autonomy.threading, "Timer"):
            autonomy.schedule_update("dns1", "SEC_UPDATE|dns1")
            autonomy.schedule_update("media1", "SEC_UPDATE|media1")
        outputs = {"dns1": (True, "SENTINEL_UPDATE status=ok upgraded=3 reboot=no pm=apt"),
                   "media1": (False, "STDERR: E: lock\nSENTINEL_UPDATE status=failed upgraded=0 reboot=no pm=apt")}
        messages = []
        with patch("sentinel.actions.run_ssh_command_real",
                   side_effect=lambda h, c, **k: outputs[h]) as ssh, \
             patch.object(notifier, "notify", side_effect=lambda *a, **k: messages.append((a, k))):
            res = autonomy.run_batch()
        self.assertEqual(sorted(r["host"] for r in res), ["dns1", "media1"])
        for call in ssh.call_args_list:
            self.assertEqual(call.args[1], autonomy.UPDATE_CMD)
            self.assertTrue(call.kwargs.get("internal"))
        self.assertEqual(len(messages), 1, "one message for the whole batch")
        a, k = messages[0]
        self.assertEqual(a[1], "autonomy")
        self.assertIn("1/2", k["title"])
        self.assertIn("dns1: 3", a[3]); self.assertIn("✗ media1", a[3])
        self.assertEqual(k["severity"], "high", "a failure raises the severity")
        h = autonomy.history()
        self.assertEqual(len(h), 2)


class TestBatchCapAndCooldown(_DB):
    def test_deferred_returns_to_queue(self):
        with patch.object(config, "AUTONOMY_UPDATES", {"enabled": True, "max_hosts_per_run": 2, "cooldown_hours": 6}):
            with patch.object(autonomy.threading, "Timer"):
                for h in ("a1", "a2", "a3"):
                    autonomy.schedule_update(h)
            with patch("sentinel.actions.run_ssh_command_real",
                       return_value=(True, "SENTINEL_UPDATE status=ok upgraded=1 reboot=no pm=apt")), \
                 patch.object(notifier, "notify"), patch.object(autonomy.threading, "Timer"):
                res = autonomy.run_batch()
            self.assertEqual(len(res), 2)
            self.assertEqual({h for h, _ in autonomy._queue}, {"a3"}, "a deferred host returns to the queue")

    def test_host_queued_twice_only_once(self):
        autonomy._queue.update({("dl", "SEC_UPDATE|dl"), ("dl", "AGENT|dl|scan")})
        calls = []
        with patch("sentinel.actions.run_ssh_command_real",
                   side_effect=lambda h, c, **k: (calls.append(h), (True, "SENTINEL_UPDATE status=ok upgraded=1 reboot=no pm=apt"))[1]), \
             patch.object(notifier, "notify"):
            autonomy.run_batch()
            autonomy._queue.add(("dl", "x"))
            autonomy.run_batch()
        self.assertEqual(calls, ["dl"], "the second time the cooldown applies")


if __name__ == "__main__":
    unittest.main()


class TestMachineThatIsOff(_DB):
    """A machine that is switched on now and then must not produce a message every time something asks to update it."""

    def _queue(self, *hosts):
        with autonomy._queue_lock:
            for h in hosts:
                autonomy._queue.add((h, "x"))

    def test_readable_reasons(self):
        r = autonomy.readable_reason("STDERR: ssh: connect to host game-machine port 22: No route to host", "unknown")
        self.assertIn("není dosažitelný", r); self.assertNotIn("STDERR", r)
        self.assertIn("odmítnuto", autonomy.readable_reason("sentinel@h: Permission denied (publickey)", "unknown"))
        self.assertEqual(autonomy.readable_reason("", "unknown"), "unknown")
        self.assertTrue(autonomy.unreachable("ssh: connect to host h port 22: Connection timed out"))
        self.assertFalse(autonomy.unreachable("dnf failed"))

    def test_an_offline_agent_is_not_tried_and_nothing_is_sent(self):
        self._queue("off-box")
        with patch.object(autonomy, "host_offline", return_value=True), patch.object(autonomy, "update_host") as up, \
                patch.object(notifier, "notify") as nt:
            self.assertEqual(autonomy.run_batch(), [])
        up.assert_not_called(); nt.assert_not_called()

    def test_failure_because_unreachable_is_logged_but_silent(self):
        self._queue("flaky-box")
        bad = {"ok": False, "host": "flaky-box", "status": "unknown", "upgraded": 0, "reboot": False,
               "out": "ssh: connect to host flaky-box port 22: No route to host"}
        with patch.object(autonomy, "host_offline", return_value=False), patch.object(autonomy, "update_host", return_value=bad), \
                patch.object(notifier, "notify") as nt:
            self.assertEqual(autonomy.run_batch(), [])
        nt.assert_not_called()
        self.assertGreater(autonomy._last_attempt("flaky-box", "update"), 0)               # the failure is on record

    def test_a_failed_try_waits_before_the_next_one(self):
        autonomy.write_log("update", "real-fail", autonomy.UPDATE_CMD, False, "status=error", "x")
        self._queue("real-fail")
        with patch.object(autonomy, "host_offline", return_value=False), patch.object(autonomy, "update_host") as up:
            autonomy.run_batch()
        up.assert_not_called()

    def test_a_real_failure_is_announced_readably(self):
        self._queue("bad-box")
        bad = {"ok": False, "host": "bad-box", "status": "error", "upgraded": 0, "reboot": False, "out": "line1\nSTDERR: dnf exploded"}
        with patch.object(autonomy, "host_offline", return_value=False), patch.object(autonomy, "update_host", return_value=bad), \
                patch.object(notifier, "notify") as nt:
            autonomy.run_batch()
        body = nt.call_args[0][3]
        self.assertIn("bad-box", body); self.assertNotIn("STDERR", body)
