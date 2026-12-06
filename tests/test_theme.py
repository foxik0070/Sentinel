"""Vzhled podle uzivatele: predvolby, vlastni barvy, bezpecnost CSS."""
import unittest

from sentinel import theme


class Motiv(unittest.TestCase):
    def test_stara_hodnota_dark_light(self):
        self.assertEqual(theme.normalizuj("light"), {"preset": "light", "custom": {}})
        self.assertEqual(theme.normalizuj("dark")["preset"], "dark")
        self.assertEqual(theme.normalizuj("nesmysl")["preset"], "auto", "neznamy -> podle systemu")

    def test_vychozi_podle_systemu(self):
        t = theme.normalizuj(None)
        self.assertEqual(t["preset"], "auto")
        self.assertTrue(theme.je_auto(t))
        self.assertFalse(theme.je_svetly(t), "svetly u auto rozhoduje prohlizec")
        self.assertEqual(theme.css_pro(t), "")

    def test_vychozi_tmavy_bez_css(self):
        self.assertEqual(theme.css_pro(theme.normalizuj("dark")), "")

    def test_predvolba_a_vlastni_barva(self):
        t = theme.normalizuj({"preset": "midnight", "custom": {"accent": "#FF0000"}})
        css = theme.css_pro(t)
        self.assertIn("--accent:#ff0000;", css)
        self.assertIn("--bg:#0b1220;", css)
        self.assertTrue(css.startswith("body,body.light-mode{"))

    def test_svetle_predvolby(self):
        self.assertTrue(theme.je_svetly(theme.normalizuj({"preset": "sepia"})))
        self.assertFalse(theme.je_svetly(theme.normalizuj({"preset": "terminal"})))

    def test_do_css_projde_jen_hex_a_zname_promenne(self):
        t = theme.normalizuj({"preset": "dark", "custom": {
            "accent": "red;} body{display:none", "bg": "</style><script>x</script>",
            "neznama": "#ffffff", "panel": "#123"}})
        self.assertEqual(t["custom"], {"panel": "#123"})
        css = theme.css_pro(t)
        self.assertNotIn("<", css)
        self.assertNotIn("display", css)


class MotivApi(unittest.TestCase):
    def test_vsechny_predvolby_maji_platne_barvy(self):
        for p, v in theme.PRESETS.items():
            self.assertIn(v["base"], ("dark", "light", "auto"), p)
            for k, x in v["vars"].items():
                self.assertIn(k, theme.PROMENNE, p)
                self.assertRegex(x, r"^#[0-9a-f]{6}$", p)


if __name__ == "__main__":
    unittest.main()
