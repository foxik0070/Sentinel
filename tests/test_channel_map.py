"""Prirazeni kanalu podle jmena pluginu.

Driv to byly dve natvrdo vypsane mnoziny jmen ve dvou cestach ingestu,
s ROZDILNYM obsahem. Dusledek nebyl teoreticky: agent_security_suspicious_activity
hlasi podstrcene SSH klice, cron persistenci a rootkity, ale v mnozine nebyl,
takze padal do kanalu 'agent' — a ten se zavira sam, kdyz zdroj poslal OK.
"""
import unittest

from sentinel import config, utils


class TestPrirazeniKanalu(unittest.TestCase):
    def test_bezpecnostni_pluginy_jdou_do_security(self):
        for p in ("agent_security_suspicious_activity",
                  "agent_security_priv_groups",
                  "agent_security_firewall_fail2ban",
                  "agent_network_port_security",
                  "detector_security"):
            with self.subTest(p):
                self.assertEqual(utils.channel_for_plugin(p), 'security')

    def test_udrzba_prebije_vzor_security(self):
        # aktualizace a restarty nejsou bezpecnostni incident (2026-12-05)
        for p in ("agent_security_vulnerability_scan", "agent_security_reboot_required"):
            with self.subTest(p):
                self.assertEqual(utils.channel_for_plugin(p), 'maintenance')

    def test_root_prebije_vzor_security(self):
        """agent_security_root_monitor odpovida i vzoru agent_security_*,
        ale patri do root — proto na poradi vyhodnoceni zalezi."""
        self.assertEqual(
            utils.channel_for_plugin("agent_security_root_monitor"), 'root')
        self.assertEqual(utils.channel_for_plugin("root_monitor"), 'root')

    def test_sentinel_alert_vzor(self):
        self.assertEqual(utils.channel_for_plugin("sentinel_alert_ping"), 'security')
        self.assertEqual(utils.channel_for_plugin("sentinel_alert_cokoli"), 'security')

    def test_neznamy_plugin_jde_do_vychoziho(self):
        self.assertEqual(utils.channel_for_plugin("agent_disk_space"), 'agent')
        self.assertEqual(utils.channel_for_plugin("necoupplne_jineho"), 'agent')

    def test_prazdne_jmeno_nespadne(self):
        self.assertEqual(utils.channel_for_plugin(""), 'agent')
        self.assertEqual(utils.channel_for_plugin(None), 'agent')

    def test_vzor_nematchuje_castecne(self):
        """agent_securityX neni agent_security_* — vzor nesmi byt prilis siroky."""
        self.assertEqual(utils.channel_for_plugin("agent_securityfoo"), 'agent')


class TestZmenaKonfigurace(unittest.TestCase):
    def setUp(self):
        self._mapa = config.CHANNEL_MAP
        self._poradi = config.CHANNEL_MAP_ORDER

    def tearDown(self):
        config.CHANNEL_MAP = self._mapa
        config.CHANNEL_MAP_ORDER = self._poradi

    def test_lze_prepsat_z_configu(self):
        config.CHANNEL_MAP = {'security': ['muj_detektor']}
        config.CHANNEL_MAP_ORDER = ['security']
        self.assertEqual(utils.channel_for_plugin("muj_detektor"), 'security')
        self.assertEqual(utils.channel_for_plugin("agent_security_suspicious_activity"),
                         'agent', "po prepsani mapy nesmi platit vychozi vzory")

    def test_prazdna_mapa_da_vychozi(self):
        config.CHANNEL_MAP = {}
        config.CHANNEL_MAP_ORDER = []
        self.assertEqual(utils.channel_for_plugin("cokoli"), 'agent')


class TestJednaImplementace(unittest.TestCase):
    def test_v_ingestu_nezustaly_natvrdo_vypsane_mnoziny(self):
        import os
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "sentinel", "routes", "agents.py")
        src = open(p, encoding="utf-8").read()
        self.assertNotIn("SECURITY_PLUGINS", src,
                         "vratila se natvrdo vypsana mnozina jmen")
        self.assertNotIn("ROOT_PLUGINS", src)
        self.assertEqual(src.count("utils.channel_for_plugin"), 2,
                         "obe cesty ingestu musi pouzivat tentyz resolver")


if __name__ == "__main__":
    unittest.main()
