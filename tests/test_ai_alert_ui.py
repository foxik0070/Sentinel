"""Vyrazne upozorneni na nalez AI: udalost ze serveru, odznak a zapis do chatu.

Testy ctou zdrojaky. Nekontroluji vzhled, ale veci, ktere se tise rozbiji:
chybejici preklad a neescapovany text od agenta.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC = os.path.join(_ROOT, "sentinel", "static")


def _cti(*c):
    with open(os.path.join(*c), encoding="utf-8") as f:
        return f.read()


class TestServer(unittest.TestCase):
    def test_ingest_emituje_vlastni_udalost(self):
        """Pres new_alert by nalez splynul s beznym hlasenim."""
        src = _cti(_ROOT, "sentinel", "routes", "agents.py")
        self.assertIn("'ai_alert'", src)

    def test_emituje_se_pro_oba_pluginy(self):
        src = _cti(_ROOT, "sentinel", "routes", "agents.py")
        self.assertIn("agent_ai_session_monitor", src)
        self.assertIn("agent_ai_response", src)

    def test_neemituje_se_pro_ok(self):
        src = _cti(_ROOT, "sentinel", "routes", "agents.py")
        usek = src[src.index("'ai_alert'") - 500:src.index("'ai_alert'")]
        self.assertIn('status.lower() not in ("ok", "resolved")', usek)

    def test_acted_jen_pri_skutecnem_zasahu(self):
        """Dry run ("would be terminated") nesmi v UI znit jako "procesy byly
        ukonceny" — driv stacilo, ze hlaseni prislo od pluginu reakce."""
        src = _cti(_ROOT, "sentinel", "routes", "agents.py")
        usek = src[src.index('"acted"'):src.index('"acted"') + 300]
        self.assertIn('startswith("AI processes terminated")', usek)
        agent = _cti(_ROOT, "..", "sentinel-agent", "checks", "ai.py") \
            if os.path.exists(os.path.join(_ROOT, "..", "sentinel-agent", "checks", "ai.py")) else None
        if agent:
            self.assertIn('"AI processes terminated by automatic response', agent)
            self.assertIn('"AI processes would be terminated', agent)

    def test_zprava_je_omezena(self):
        """Zprava od agenta muze byt dlouha; do UI jde zkracena."""
        src = _cti(_ROOT, "sentinel", "routes", "agents.py")
        usek = src[src.index("'ai_alert'"):src.index("'ai_alert'") + 700]
        self.assertRegex(usek, r"\[:\d+\]")


class TestUI(unittest.TestCase):
    def setUp(self):
        self.js = _cti(_STATIC, "script-core.js")

    def test_posloucha_udalost(self):
        self.assertIn("socket.on('ai_alert'", self.js)

    def test_pise_do_chatu(self):
        self.assertIn("_aiAlertToChat", self.js)
        self.assertIn("chatHistory.appendChild", self.js)

    def test_ukazuje_vyrazny_pruh(self):
        self.assertIn("ai-alert-banner", self.js)

    def test_pruh_se_da_zavrit(self):
        self.assertIn("_aiAlertClose", self.js)

    def test_opakovani_se_tlumi(self):
        """Tentyz nalez nema vyskakovat pri kazdem hlaseni agenta."""
        self.assertIn("_aiAlertSeen", self.js)
        self.assertIn("_AI_ALERT_REPEAT_MS", self.js)


class TestEscapovani(unittest.TestCase):
    """Zprava od agenta je NEDUVERYHODNY text.

    Do chatu se zamerne NEvklada pres markdown: text pochazi ze stroje,
    kde ho muze ovlivnit uzivatel (jmeno nastroje, prikazova radka).
    """

    def setUp(self):
        self.js = _cti(_STATIC, "script-core.js")
        i = self.js.index("function _aiAlertBanner")
        self.usek = self.js[i:]

    def test_existuje_escapovani(self):
        self.assertIn("function _aiEsc", self.js)

    def test_escapuje_zavorky_i_uvozovky(self):
        i = self.js.index("function _aiEsc")
        f = self.js[i:i + 400]
        for znak in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(znak, f)

    def test_vsechna_pole_od_agenta_escapovana(self):
        for pole in ("data.host", "data.message", "data.ts", "kdy"):
            for m in re.finditer(r"\$\{([^}]*%s[^}]*)\}" % re.escape(pole), self.usek):
                vyraz = m.group(1)
                self.assertIn("_aiEsc", vyraz,
                              "%s jde do HTML neescapovane: %s" % (pole, vyraz.strip()))

    def test_do_chatu_nejde_markdown(self):
        """_mdRender by HTML propustil."""
        i = self.js.index("function _aiAlertToChat")
        f = self.js[i:i + 1400]
        self.assertNotIn("_mdRender", f)
        self.assertNotIn("appendMessage(", f)


class TestPreklady(unittest.TestCase):
    def test_klice_jsou_v_obou_jazycich(self):
        i18n = _cti(_STATIC, "i18n.js")
        js = _cti(_STATIC, "script-core.js")
        pouzite = set(re.findall(r"t\('(ai_alert_[a-z_]+)'\)", js))
        self.assertTrue(pouzite, "zadne klice nenalezeny, test by byl naprazdno")
        for klic in sorted(pouzite):
            pocet = len(re.findall(r"^\s*%s:" % re.escape(klic), i18n, re.M))
            self.assertEqual(pocet, 2, "%s je definovan %dx, ocekavam 2" % (klic, pocet))

    def test_rozlisuje_zasah_od_nalezu(self):
        """Nalez a provedeny zasah nejsou totez."""
        i18n = _cti(_STATIC, "i18n.js")
        self.assertIn("ai_alert_acted_title", i18n)
        self.assertIn("ai_alert_title", i18n)


if __name__ == "__main__":
    unittest.main()
