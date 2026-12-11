"""Dlouhy komentar v karte se sbaluje a rozbaleni prezije obnovu seznamu.

Seznam incidentu se prekresluje kazde 3 s. Obnova si pamatuje stav prvku
`details[data-group-key]` — prvek BEZ toho klice se proto po treh
sekundach zavre, i kdyz ho clovek prave rozbalil. Narazilo se na to uz
u rozepsaneho komentare a u nabidky akci, takze to hlida test.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ZDROJ = os.path.join(_ROOT, "sentinel", "routes", "issues.py")
_JS = os.path.join(_ROOT, "sentinel", "static", "script-modals.js")


class TestSbalovaniKomentare(unittest.TestCase):

    def setUp(self):
        with open(_ZDROJ, encoding="utf-8") as f:
            self.src = f.read()

    def test_dlouhy_komentar_se_sbaluje(self):
        self.assertIn("len(text) > 160", self.src,
                      "dlouhy komentar se musi sbalit, jinak prekryje kartu")

    def test_sbaleny_komentar_ma_klic_pro_obnovu(self):
        self.assertRegex(self.src, r"details data-group-key='cmt:\{kb64\}:",
                         "bez data-group-key obnova rozbaleni zavre")

    def test_seznam_zaznamu_ma_klic_pro_obnovu(self):
        self.assertRegex(self.src, r"details data-group-key='rec:\{kb64\}'")

    def test_kratky_komentar_zustava_inline(self):
        # Kratky komentar se nema schovavat za rozbalovani.
        self.assertIn("if not dlouhy:", self.src)


class TestObnovaZachovavaStav(unittest.TestCase):
    """Druha strana teze veci: obnova musi stav skutecne obnovovat."""

    def setUp(self):
        with open(_JS, encoding="utf-8") as f:
            self.js = f.read()

    def test_obnova_cte_i_zapisuje_stav_skupin(self):
        self.assertIn("details[data-group-key]", self.js)
        self.assertIn("openGroups.has(key)", self.js)

    def test_vsechny_details_v_karte_maji_klic(self):
        """Kazde <details>, ktere server vykresli do karty, musi mit klic."""
        with open(_ZDROJ, encoding="utf-8") as f:
            src = f.read()
        bez_klice = []
        for m in re.finditer(r"<details(?![^>]*data-group-key)[^>]*>", src):
            # Radek s definici, aby slo poznat, kde to je.
            radek = src[:m.start()].count("\n") + 1
            bez_klice.append("%s:%d" % (os.path.basename(_ZDROJ), radek))
        self.assertEqual(bez_klice, [],
                         "<details> bez data-group-key se po obnove zavre: %s"
                         % bez_klice)


if __name__ == "__main__":
    unittest.main()
