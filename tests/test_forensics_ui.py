"""Modal a jeho skript si musi odpovidat.

Pri uprave modalu se snadno prejmenuje ID v jednom souboru a ne v druhem.
Dusledek je tichy: prvek se nenajde, pohled se nevykresli a nikde neni
chyba — presne to se stalo pri prvnim zapojeni novych zalozek.
"""
import os
import re
import unittest

_KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HTML = os.path.join(_KOREN, "sentinel", "templates", "index.html")
_JS = os.path.join(_KOREN, "sentinel", "static", "script-modals.js")


def _cti(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


class TestModalAForenzniSkript(unittest.TestCase):
    def setUp(self):
        self.html = _cti(_HTML)
        self.js = _cti(_JS)

    def test_vsechna_ocekavana_id_v_html_existuji(self):
        ocekava = set(re.findall(r"getElementById\('(forensics-[a-z-]+)'\)", self.js))
        self.assertTrue(ocekava, "test nenasel zadna ID, regex se rozbil")
        chybi = [i for i in sorted(ocekava) if f'id="{i}"' not in self.html]
        self.assertEqual(chybi, [], f"skript ceka ID, ktera v modalu nejsou: {chybi}")

    def test_vsechny_handlery_z_modalu_existuji(self):
        fns = set(re.findall(r'on(?:click|change|input|keydown)="([_a-zA-Z0-9]+)\(',
                             self.html))
        fns = {f for f in fns if 'orensic' in f}
        self.assertTrue(fns, "v modalu nejsou zadne forenzni handlery")
        chybi = [f for f in sorted(fns) if f"function {f}(" not in self.js]
        self.assertEqual(chybi, [], f"modal vola nedefinovane funkce: {chybi}")

    def test_zalozky_maji_obal_ovladani(self):
        """Kazdy pohled musi mit v _FORENSIC_CONTROLS zapis, jinak se mu
        schovaji vsechny prvky."""
        pohledy = re.search(r"_FORENSIC_VIEWS = \[([^\]]+)\]", self.js).group(1)
        pohledy = re.findall(r"'([a-z]+)'", pohledy)
        ovladani = re.search(r"_FORENSIC_CONTROLS = \{(.+?)\n\};", self.js, re.S).group(1)
        for p in pohledy:
            with self.subTest(p):
                self.assertIn(f"{p}:", ovladani, f"pohled {p} nema zapis v ovladani")

    def test_obaly_ovladani_v_html_existuji(self):
        obaly = set(re.findall(r"getElementById\((?:'|\")(forensics-ctl-[a-z]+)", self.js))
        obaly |= set(re.findall(r"'(forensics-ctl-[a-z]+)'", self.js))
        for o in sorted(obaly):
            with self.subTest(o):
                self.assertIn(f'id="{o}"', self.html)


class TestZivaObnova(unittest.TestCase):
    def setUp(self):
        self.js = _cti(_JS)
        self.html = _cti(_HTML)

    def test_interval_se_pri_zavreni_rusi(self):
        """Bez zruseni by se dotazovalo dal i po zavreni modalu."""
        usek = self.js[self.js.index("function closeForensics"):]
        usek = usek[:usek.index("function closeForensicsOutside")]
        self.assertIn("_forensicsStopLive", usek)

    def test_nespusti_se_dva_intervaly(self):
        usek = self.js[self.js.index("function _forensicsStartLive"):]
        usek = usek[:usek.index("function _forensicsStopLive")]
        self.assertIn("_forensicsStopLive()", usek,
                      "start neukoncuje predchozi interval")

    def test_jde_pozastavit(self):
        self.assertIn("function toggleForensicsLive", self.js)
        self.assertIn("toggleForensicsLive()", self.html,
                      "pozastaveni neni z modalu dosazitelne")

    def test_stav_je_videt(self):
        self.assertIn('id="forensics-live"', self.html)
        self.assertIn("function _forensicsRenderLive", self.js)

    def test_obnova_nemaze_obsah_na_spinner(self):
        """Blikani seznamu pod rukou je horsi nez o chvili starsi data."""
        usek = self.js[self.js.index("function loadForensics(tiche)"):]
        usek = usek[:usek.index("function runForensicsSearch")]
        self.assertIn("!tiche", usek)

    def test_hledani_se_samo_neprekresluje(self):
        """Dotaz spousti uzivatel a sam od sebe se menit nema."""
        self.assertIn("_forensicsView !== 'search'", self.js)


if __name__ == "__main__":
    unittest.main()
