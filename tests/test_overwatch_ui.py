"""UI pro uzly clusteru: preklady, shoda cisel a stav skupin.

Testy ctou zdrojaky. Nekontroluji vzhled, ale veci, ktere se v minulosti
rozbily tise: chybejici preklad, odznak ukazujici jine cislo nez modal,
a stav skupin, ktery neprezil obnovu.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC = os.path.join(_ROOT, "sentinel", "static")
_TEMPLATES = os.path.join(_ROOT, "sentinel", "templates")


def _cti(*cesta):
    with open(os.path.join(*cesta), encoding="utf-8") as f:
        return f.read()


class TestPreklady(unittest.TestCase):
    def test_kazdy_ow_klic_existuje_v_obou_jazycich(self):
        i18n = _cti(_STATIC, "i18n.js")
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        html = _cti(_TEMPLATES, "index.html")

        pouzite = set(re.findall(r"t\(['\"](ow_[a-z_]+)['\"]", js))
        pouzite |= set(re.findall(r'data-i18n(?:-title|-placeholder)?="(ow_[a-z_]+)"', html))
        self.assertTrue(pouzite, "zadne ow_ klice nenalezeny — test by byl naprazdno")

        for klic in sorted(pouzite):
            # Klic musi byt definovany dvakrat: v ceske a anglicke sekci.
            pocet = len(re.findall(r"^\s*%s:" % re.escape(klic), i18n, re.M))
            self.assertEqual(pocet, 2,
                             "%s je definovan %dx, ocekavam 2 (CS + EN)" % (klic, pocet))

    def test_zadny_ow_klic_neni_nepouzity(self):
        i18n = _cti(_STATIC, "i18n.js")
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        html = _cti(_TEMPLATES, "index.html")
        definovane = set(re.findall(r"^\s*(ow_[a-z_]+):", i18n, re.M))
        pouzite = set(re.findall(r"t\(['\"](ow_[a-z_]+)['\"]", js))
        pouzite |= set(re.findall(r'data-i18n(?:-title|-placeholder)?="(ow_[a-z_]+)"', html))
        self.assertEqual(definovane - pouzite, set())


class TestShodaCisel(unittest.TestCase):
    """Odznak a modal musi cist tataz cisla.

    V minulosti se rozesly: odznak pocital z plne tabulky, modal z vyberu
    se stropem, ktery nerozlisoval stav. V hlavicce svitilo jine cislo nez
    v modalu (bod 40).
    """

    def test_modal_bere_cisla_ze_souhrnu(self):
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        usek = js[js.index("function openOverwatch"):]
        self.assertIn("/api/overwatch/summary", usek,
                      "modal musi brat cisla ze souhrnu, ne scitat stazene radky")

    def test_hlavicka_modalu_necita_stazene_radky(self):
        """Karty a hlavicka berou pocty z agregatu serveru (reporters/summary),
        nikdy ze stazenych radku uzlu."""
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        usek = js[js.index("function _owRender"):]
        usek = usek[:usek.index("\n}")]
        self.assertIn("_owReporters", usek)
        self.assertNotIn("_owNodes", usek,
                         "cisla v hlavicce a kartach se nesmi pocitat ze stazenych radku")

    def test_odznak_cte_stejna_pole(self):
        core = _cti(_STATIC, "script-core.js")
        self.assertIn("overwatch_bad", core)
        self.assertIn("overwatch_nodes", core)

    def test_server_posila_obe_pole(self):
        system = _cti(_ROOT, "sentinel", "routes", "system.py")
        self.assertIn('"overwatch_bad"', system)
        self.assertIn('"overwatch_nodes"', system)


class TestStavPodokna(unittest.TestCase):
    """Obnova (openOverwatch kazdym kliknutim na obnovit) prekresli pod-okno.
    Otevrena zalozka a rozepsany filtr uzlu ji musi prezit (pouceni z 42h)."""

    def test_zalozka_je_v_pameti(self):
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        self.assertIn("_owCurTab", js[js.index("function _owSubRender"):])

    def test_filtr_se_cte_pred_prekreslenim(self):
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        usek = js[js.index("function _owSubRender"):]
        usek = usek[:usek.index("\n}")]
        self.assertLess(usek.index("getElementById('ow-n-q')"), usek.index("m.innerHTML"))
        self.assertIn("document.getElementById('ow-n-q').value = q", usek)


class TestEscapovani(unittest.TestCase):
    """Stav a duvod prichazi z clusteru, takze do HTML jen escapovane."""

    def test_duvod_a_uzel_jsou_escapovane(self):
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core
        usek = js[js.index("function _owRender"):]
        for pole in ("u.duvod", "u.uzel", "u.stav"):
            # Pole se smi do HTML dostat jen uvnitr _escape(...).
            for nalez in re.finditer(r"\$\{([^}]*%s[^}]*)\}" % re.escape(pole), usek):
                vyraz = nalez.group(1)
                self.assertIn("_escape", vyraz,
                              "%s jde do HTML neescapovane: %s" % (pole, vyraz.strip()))


class TestOvladani(unittest.TestCase):
    def test_vsechny_funkce_z_onclick_existuji(self):
        """Duplikuje obecny hlidac, ale drzi to u teto obrazovky.

        Dve tlacitka u karet issue kdysi nedelala nic, protoze funkce
        v JS vubec nebyly a klik koncil na ReferenceError bez hlasky.
        """
        html = _cti(_TEMPLATES, "index.html")
        js = _cti(_STATIC, "script-modals.js") + _cti(_STATIC, "script-core.js")  # badge is in script-core + _cti(_STATIC, "script-core.js")
        funkce = set(re.findall(r'on\w+="(_?ow[A-Za-z_]*|openOverwatch|closeOverwatch\w*|exportOverwatchCSV)\(', html))
        self.assertTrue(funkce, "zadne ovladani nenalezeno")
        for f in sorted(funkce):
            self.assertRegex(js, r"function %s\s*\(" % re.escape(f),
                             "funkce %s() v JS neexistuje" % f)


if __name__ == "__main__":
    unittest.main()
