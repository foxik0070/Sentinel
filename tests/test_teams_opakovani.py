"""Zprava do Teams, kterou se nepodari odeslat, se zkusi poslat znovu."""
import unittest
from unittest import mock

from sentinel import config, notifier, utils


class TestTeamsOpakovani(unittest.TestCase):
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

    def test_selhani_jde_do_fronty_a_opakovani_dorucit(self):
        odeslano = []
        def post(url, json=None, headers=None, timeout=None):
            if not odeslano:
                odeslano.append("chyba")
                raise ConnectionError("vypadek")
            odeslano.append(json["body"]["messageBody"])
            return mock.Mock(raise_for_status=lambda: None)
        with mock.patch.object(utils.requests, "post", side_effect=post):
            utils.send_to_teams("Node: cn1 down", "infra")
            with notifier._retry_lock:
                self.assertEqual(len(notifier._retry_queue), 1)
                fn, args, kwargs, pokus, _ = notifier._retry_queue[0]
            fn(*args, **kwargs)   # to, co udela retry worker
        self.assertEqual(len(odeslano), 2)
        self.assertIn("cn1 down", odeslano[1])

    def test_uspech_nic_nezaradi(self):
        with mock.patch.object(utils.requests, "post", return_value=mock.Mock(raise_for_status=lambda: None)):
            utils.send_to_teams("ok", "infra")
        self.assertEqual(len(notifier._retry_queue), 0)


if __name__ == "__main__":
    unittest.main()
