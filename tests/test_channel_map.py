"""Channel assignment by plugin name.

It used to be two hardcoded sets of names in two ingest paths, with DIFFERENT
content. The consequence was not theoretical: agent_security_suspicious_activity
reports planted SSH keys, cron persistence and rootkits, but it was not in the
set, so it fell into the 'agent' channel — which closes itself when the source
sends OK.
"""
import unittest

from sentinel import config, utils


class TestChannelAssignment(unittest.TestCase):
    def test_security_plugins_go_to_security(self):
        for p in ("agent_security_suspicious_activity",
                  "agent_security_priv_groups",
                  "agent_security_firewall_fail2ban",
                  "agent_network_port_security",
                  "detector_security"):
            with self.subTest(p):
                self.assertEqual(utils.channel_for_plugin(p), 'security')

    def test_maintenance_overrides_security_pattern(self):
        # updates and reboots are not a security incident (2026-12-05)
        for p in ("agent_security_vulnerability_scan", "agent_security_reboot_required"):
            with self.subTest(p):
                self.assertEqual(utils.channel_for_plugin(p), 'maintenance')

    def test_root_overrides_security_pattern(self):
        """agent_security_root_monitor also matches the pattern agent_security_*,
        but it belongs to root — so the evaluation order matters."""
        self.assertEqual(
            utils.channel_for_plugin("agent_security_root_monitor"), 'root')
        self.assertEqual(utils.channel_for_plugin("root_monitor"), 'root')

    def test_sentinel_alert_pattern(self):
        self.assertEqual(utils.channel_for_plugin("sentinel_alert_ping"), 'security')
        self.assertEqual(utils.channel_for_plugin("sentinel_alert_anything"), 'security')

    def test_unknown_plugin_goes_to_default(self):
        self.assertEqual(utils.channel_for_plugin("agent_disk_space"), 'agent')
        self.assertEqual(utils.channel_for_plugin("something_else_entirely"), 'agent')

    def test_empty_name_does_not_crash(self):
        self.assertEqual(utils.channel_for_plugin(""), 'agent')
        self.assertEqual(utils.channel_for_plugin(None), 'agent')

    def test_pattern_does_not_match_partially(self):
        """agent_securityX is not agent_security_* — the pattern must not be too broad."""
        self.assertEqual(utils.channel_for_plugin("agent_securityfoo"), 'agent')


class TestConfigChange(unittest.TestCase):
    def setUp(self):
        self._map = config.CHANNEL_MAP
        self._order = config.CHANNEL_MAP_ORDER

    def tearDown(self):
        config.CHANNEL_MAP = self._map
        config.CHANNEL_MAP_ORDER = self._order

    def test_can_be_overridden_from_config(self):
        config.CHANNEL_MAP = {'security': ['my_detector']}
        config.CHANNEL_MAP_ORDER = ['security']
        self.assertEqual(utils.channel_for_plugin("my_detector"), 'security')
        self.assertEqual(utils.channel_for_plugin("agent_security_suspicious_activity"),
                         'agent', "after overriding the map the default patterns must not apply")

    def test_empty_map_gives_default(self):
        config.CHANNEL_MAP = {}
        config.CHANNEL_MAP_ORDER = []
        self.assertEqual(utils.channel_for_plugin("anything"), 'agent')


class TestSingleImplementation(unittest.TestCase):
    def test_no_hardcoded_sets_left_in_ingest(self):
        import os
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "sentinel", "routes", "agents.py")
        src = open(p, encoding="utf-8").read()
        self.assertNotIn("SECURITY_PLUGINS", src,
                         "a hardcoded set of names came back")
        self.assertNotIn("ROOT_PLUGINS", src)
        self.assertEqual(src.count("utils.channel_for_plugin"), 2,
                         "both ingest paths must use the same resolver")


if __name__ == "__main__":
    unittest.main()
