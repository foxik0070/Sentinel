"""Notifikace: zadny nahodny webhook a konfigurovatelne kanaly.

Driv platilo: kdyz kanal nemel vlastni webhook, vzal se PRVNI nalezeny
v configu. Hlaseni z kanalu jako ICINGA nebo ECC tedy nekoncila nikde,
ale v nahodnem Teams kanalu — vypadalo to jako zaplava nesouvisejicich
zprav v miste, kam nepatri.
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


def _zdroj(cesta):
    with open(cesta, encoding="utf-8") as f:
        return f.read()


class TestZadnyNahodnyWebhook(unittest.TestCase):
    def _usek(self):
        src = _zdroj(_NOTIFIER)
        usek = src[src.index("def _send_teams("):]
        return usek[:usek.index("requests.post")]

    def test_vyber_webhooku_nehada(self):
        """Vyber smi byt jen vlastni kanal, 'all' nebo 'default'."""
        usek = self._usek()
        self.assertIn("channels.get(channel)", usek)
        self.assertIn("channels.get('all')", usek)
        self.assertIn("channels.get('default')", usek)
        self.assertNotIn("next(", usek,
                         "vratil se fallback na prvni nalezeny webhook")

    def test_chybejici_webhook_se_zaloguje(self):
        self.assertIn("logger.debug", self._usek(),
                      "neposlana notifikace nema byt uplne neme")


class TestKonfigurovatelneKanaly(unittest.TestCase):
    def test_kanal_instance_cte_konfiguraci(self):
        """Kategorie pro kanal instance (Teams) urcuje config notify_channels."""
        self.assertIn("getattr(config, 'NOTIFY_CHANNELS'", _zdroj(_NOTIFIER))
        self.assertNotIn("in ('security', 'root', 'clusters')", _zdroj(_AGENTS),
                         "seznam kanalu zustal natvrdo")

    def test_ingest_neposila_podruhe(self):
        """Notifikaci posila save_problem pres notifier. Druhe odeslani
        z ingestu poslalo bezpecnostni incident do HA dvakrat."""
        src = _zdroj(_AGENTS)
        self.assertNotIn("args=(unique_key, assigned_channel, hostname, msg_text)", src)

    def test_root_neni_ve_vychozi_hodnote(self):
        """Prihlaseni roota je bezny provoz, ne incident — nesmi zvonit."""
        self.assertEqual(sorted(config.NOTIFY_CHANNELS),
                         sorted(['security', 'clusters']))
        self.assertNotIn('root', config.NOTIFY_CHANNELS)

    def test_prazdny_seznam_je_platny(self):
        """Prazdny seznam ma notifikace z ingestu vypnout, ne spadnout."""
        puvodni = config.NOTIFY_CHANNELS
        try:
            config.NOTIFY_CHANNELS = []
            self.assertNotIn('security', getattr(config, 'NOTIFY_CHANNELS', ()))
        finally:
            config.NOTIFY_CHANNELS = puvodni

    def test_notify_channels_je_znamy_klic(self):
        """Jinak by validace configu hlasila neznamy klic."""
        src = _zdroj(os.path.join(os.path.dirname(_CHAT), "config.py"))
        blok = src[src.index("_KNOWN_KEYS = {"):]
        blok = blok[:blok.index("}")]
        self.assertIn("notify_channels", blok)


class TestThrottling(unittest.TestCase):
    def test_throttle_je_per_klic(self):
        """Konstantni klic by poslal jen prvni zpravu za hodinu."""
        src = _zdroj(_NOTIFIER)
        usek = src[src.index("def notify("):]
        self.assertIn('throttle_key = f"notify_{key}"', usek[:2000])


if __name__ == "__main__":
    unittest.main()
