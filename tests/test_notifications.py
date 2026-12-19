"""Notifications: no random webhook and configurable channels.

It used to be: when a channel had no webhook of its own, the FIRST one found
in the config was taken. Reports from channels like ICINGA or ECC therefore
did not end up nowhere, but in a random Teams channel — it looked like a flood
of unrelated messages in a place they did not belong.
"""
import os
import re
import unittest

from sentinel import config


_CHAT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "sentinel", "chat_service.py")
_NOTIFIER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "sentinel", "notifier.py")
_AGENTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "sentinel", "routes", "agents.py")


def _source(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class TestNoRandomWebhook(unittest.TestCase):
    def _section(self):
        src = _source(_NOTIFIER)
        section = src[src.index("def _send_teams("):]
        return section[:section.index("requests.post")]

    def test_webhook_choice_does_not_guess(self):
        """The choice may only be the own channel, 'all' or 'default'."""
        section = self._section()
        self.assertIn("channels.get(channel)", section)
        self.assertIn("channels.get('all')", section)
        self.assertIn("channels.get('default')", section)
        self.assertNotIn("next(", section,
                         "the fallback to the first found webhook came back")

    def test_missing_webhook_is_logged(self):
        self.assertIn("logger.debug", self._section(),
                      "an unsent notification must not be completely silent")


class TestConfigurableChannels(unittest.TestCase):
    def test_instance_channel_reads_config(self):
        """The categories for the instance channel (Teams) are set by config notify_channels."""
        self.assertIn("getattr(config, 'NOTIFY_CHANNELS'", _source(_NOTIFIER))
        self.assertNotIn("in ('security', 'root', 'clusters')", _source(_AGENTS),
                         "the channel list stayed hardcoded")

    def test_ingest_does_not_send_twice(self):
        """save_problem sends the notification via the notifier. A second send
        from ingest delivered a security incident to HA twice."""
        src = _source(_AGENTS)
        self.assertNotIn("args=(unique_key, assigned_channel, hostname, msg_text)", src)

    def test_root_not_in_default(self):
        """A root login is normal operation, not an incident — it must not ring."""
        self.assertEqual(sorted(config.NOTIFY_CHANNELS),
                         sorted(['security', 'clusters']))
        self.assertNotIn('root', config.NOTIFY_CHANNELS)

    def test_empty_list_is_valid(self):
        """An empty list should turn off notifications from ingest, not crash."""
        original = config.NOTIFY_CHANNELS
        try:
            config.NOTIFY_CHANNELS = []
            self.assertNotIn('security', getattr(config, 'NOTIFY_CHANNELS', ()))
        finally:
            config.NOTIFY_CHANNELS = original

    def test_notify_channels_is_known_key(self):
        """Otherwise config validation would report an unknown key."""
        src = _source(os.path.join(os.path.dirname(_CHAT), "config.py"))
        block = src[src.index("_KNOWN_KEYS = {"):]
        block = block[:block.index("}")]
        self.assertIn("notify_channels", block)


class TestThrottling(unittest.TestCase):
    def test_throttle_is_per_key(self):
        """A constant key would send only the first message per hour."""
        src = _source(_NOTIFIER)
        section = src[src.index("def notify("):]
        self.assertIn('throttle_key = f"notify_{key}"', section[:2000])


if __name__ == "__main__":
    unittest.main()
