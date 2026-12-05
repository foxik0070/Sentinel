"""Zobrazene casy se nesmi skladat rezanim ISO retezce.

Server posila ISO 8601 v UTC s priponou +00:00. `iso.slice(0,16)` tu
priponu zahodi a vysledek se zobrazi jako MISTNI cas — v zime o hodinu
zpet, v lete o dve. Proto se vsude pouzivaji fmtTs/fmtDate/fmtClock,
ktere prevadeji pres Date.

Test cte zdroj, takze novy vyskyt se odhali pri commitu, ne az z toho,
ze uzivateli nesedi casy proti logum.
"""
import os
import re
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "sentinel", "static")

_SOUBORY = ("script-core.js", "script-agents.js", "script-modals.js", "script-ui.js")

# Rezani, ktere NENI zobrazeny cas a smi zustat:
#  - toISOString() ... nazvy souboru a klice pro osy grafu
#  - hash?.slice   ... zkraceni hashe
#  - catch { return isoStr.slice ... nedosazitelny fallback v _relTime
_POVOLENE = ("toISOString", "hash?.slice", "catch { return isoStr.slice")

_REZ = re.compile(r"\.slice\(\s*(?:0\s*,\s*(?:10|16|19)|11\s*,\s*16)\s*\)")


def _radky(jmeno):
    with open(os.path.join(_STATIC, jmeno), encoding="utf-8") as f:
        return f.readlines()


class TestZadneRezaniCasu(unittest.TestCase):
    def test_zdrojove_soubory_existuji(self):
        """Pojistka, aby test neprosel naprazdno pri prejmenovani."""
        for jmeno in _SOUBORY:
            self.assertTrue(os.path.isfile(os.path.join(_STATIC, jmeno)), jmeno)

    def test_nikde_se_necas_nereze(self):
        nalezy = []
        for jmeno in _SOUBORY:
            for i, radek in enumerate(_radky(jmeno), 1):
                if radek.lstrip().startswith("//"):
                    continue
                if not _REZ.search(radek):
                    continue
                if any(p in radek for p in _POVOLENE):
                    continue
                nalezy.append(f"{jmeno}:{i}: {radek.strip()[:110]}")
        self.assertEqual(nalezy, [], "zobrazeny cas se reze z ISO retezce:\n"
                                     + "\n".join(nalezy))

    def test_formatovace_existuji(self):
        jadro = "".join(_radky("script-core.js"))
        for fn in ("function fmtTs", "function fmtDate", "function fmtClock"):
            self.assertIn(fn, jadro, f"{fn} chybi v script-core.js")

    def test_formatovace_prevadeji_pres_Date(self):
        """Samotna existence nestaci — musi skutecne prevadet, ne rezat."""
        jadro = "".join(_radky("script-core.js"))
        usek = jadro[jadro.index("function fmtTs"):]
        usek = usek[:usek.index("function _tickHeaderClock")]
        self.assertIn("new Date(", usek)
        self.assertIn("toLocaleString", usek)
        self.assertNotIn(".slice(", usek)


class TestHodinyVHlavicce(unittest.TestCase):
    def setUp(self):
        self._sablona = os.path.join(
            os.path.dirname(_STATIC), "templates", "index.html")

    def test_hlavicka_ma_hodiny(self):
        with open(self._sablona, encoding="utf-8") as f:
            html = f.read()
        self.assertIn('id="header-clock"', html)

    def test_hodiny_se_aktualizuji(self):
        jadro = "".join(_radky("script-core.js"))
        self.assertIn("_tickHeaderClock", jadro)
        self.assertIn("setInterval(_tickHeaderClock", jadro)

    def test_hodiny_rikaji_zonu(self):
        """Kdyz cas nesedi proti logum, musi byt poznat, cim to je."""
        jadro = "".join(_radky("script-core.js"))
        self.assertIn("resolvedOptions().timeZone", jadro)
        self.assertIn("getTimezoneOffset", jadro)


if __name__ == "__main__":
    unittest.main()
