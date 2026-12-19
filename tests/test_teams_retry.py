"""A Teams message that fails to send is retried."""
import unittest
from unittest import mock

from sentinel import config, notifier, utils


class TestTeamsRetry(unittest.TestCase):
    def setUp(self):
        self.p = [mock.patch.object(config, "TEAMS_ENABLED", True, create=True),
                  mock.patch.object(config, "TEAMS_CHANNELS", {"infra": "https://teams.example.org/hook"}, create=True)]
        for x in self.p: x.start()
        with notifier._retry_lock:
            notifier._retry_queue.clear()

    def tearDown(self):
        for x in self.p: x.stop()
        with notifier._retry_lock:
            notifier._retry_queue.clear()

    def test_failure_queued_and_retry_delivers(self):
        sent = []
        def post(url, json=None, headers=None, timeout=None):
            if not sent:
                sent.append("error")
                raise ConnectionError("outage")
            sent.append(json["body"]["messageBody"])
            return mock.Mock(raise_for_status=lambda: None)
        with mock.patch.object(utils.requests, "post", side_effect=post):
            utils.send_to_teams("Node: cn1 down", "infra")
            with notifier._retry_lock:
                self.assertEqual(len(notifier._retry_queue), 1)
                fn, args, kwargs, attempt, _ = notifier._retry_queue[0]
            fn(*args, **kwargs)   # what the retry worker does
        self.assertEqual(len(sent), 2)
        self.assertIn("cn1 down", sent[1])

    def test_success_queues_nothing(self):
        with mock.patch.object(utils.requests, "post", return_value=mock.Mock(raise_for_status=lambda: None)):
            utils.send_to_teams("ok", "infra")
        self.assertEqual(len(notifier._retry_queue), 0)


if __name__ == "__main__":
    unittest.main()
