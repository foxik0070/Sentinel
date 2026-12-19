"""Grouping of personal notifications: a series of reports must not mean a series of messages."""
import unittest
from unittest import mock

from sentinel import notifier


class Grouping(unittest.TestCase):
    def setUp(self):
        notifier._groups.clear()
        self.sent = []
        self.fn = lambda ti, bo: self.sent.append((ti, bo))
        # the timer is not started — flushing is called by hand
        self.p = mock.patch.object(notifier.threading, "Timer")
        self.p.start()

    def tearDown(self):
        self.p.stop()
        notifier._groups.clear()

    def _send(self, n, sev="medium", target=("alice", "ha")):
        for i in range(n):
            notifier._send_to_target(target, self.fn, f"T{i}", f"[h] message {i}", sev)

    def test_first_immediately_rest_in_one_message(self):
        self._send(20)
        self.assertEqual(len(self.sent), 1, "the first leaves immediately, the rest waits")
        notifier._flush_group(("alice", "ha"))
        self.assertEqual(len(self.sent), 2)
        self.assertIn("19 hlášení", self.sent[1][0])
        self.assertIn("a dalších 4", self.sent[1][1])

    def test_single_waiting_goes_unchanged(self):
        self._send(2)
        notifier._flush_group(("alice", "ha"))
        self.assertEqual([t for t, _ in self.sent], ["T0", "T1"])

    def test_critical_immediately_but_capped(self):
        self._send(10, sev="critical")
        self.assertEqual(len(self.sent), notifier.GROUP_CRITICAL_IMMEDIATE)

    def test_targets_are_separate(self):
        self._send(3, target=("alice", "ha"))
        self._send(3, target=("bob", "ha"))
        self.assertEqual(len(self.sent), 2, "each target has its own window")

    def test_after_window_immediately_again(self):
        self._send(1)
        notifier._groups[("alice", "ha")]["od"] -= notifier.GROUP_WINDOW_S + 1
        self._send(1)
        self.assertEqual(len(self.sent), 2)


if __name__ == "__main__":
    unittest.main()
