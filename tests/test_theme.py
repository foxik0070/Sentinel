"""Per-user appearance: presets, custom colours, CSS safety."""
import unittest

from sentinel import theme


class Theme(unittest.TestCase):
    def test_old_value_dark_light(self):
        self.assertEqual(theme.normalize("light"), {"preset": "light", "custom": {}})
        self.assertEqual(theme.normalize("dark")["preset"], "dark")
        self.assertEqual(theme.normalize("nonsense")["preset"], "auto", "unknown -> follow the system")

    def test_default_follows_system(self):
        t = theme.normalize(None)
        self.assertEqual(t["preset"], "auto")
        self.assertTrue(theme.is_auto(t))
        self.assertFalse(theme.is_light(t), "for auto the browser decides light/dark")
        self.assertEqual(theme.css_for(t), "")

    def test_default_dark_without_css(self):
        self.assertEqual(theme.css_for(theme.normalize("dark")), "")

    def test_preset_and_custom_colour(self):
        t = theme.normalize({"preset": "midnight", "custom": {"accent": "#FF0000"}})
        css = theme.css_for(t)
        self.assertIn("--accent:#ff0000;", css)
        self.assertIn("--bg:#0b1220;", css)
        self.assertTrue(css.startswith("body,body.light-mode{"))

    def test_light_presets(self):
        self.assertTrue(theme.is_light(theme.normalize({"preset": "sepia"})))
        self.assertFalse(theme.is_light(theme.normalize({"preset": "terminal"})))

    def test_only_hex_and_known_variables_reach_css(self):
        t = theme.normalize({"preset": "dark", "custom": {
            "accent": "red;} body{display:none", "bg": "</style><script>x</script>",
            "unknown": "#ffffff", "panel": "#123"}})
        self.assertEqual(t["custom"], {"panel": "#123"})
        css = theme.css_for(t)
        self.assertNotIn("<", css)
        self.assertNotIn("display", css)


class ThemeApi(unittest.TestCase):
    def test_all_presets_have_valid_colours(self):
        for p, v in theme.PRESETS.items():
            self.assertIn(v["base"], ("dark", "light", "auto"), p)
            for k, x in v["vars"].items():
                self.assertIn(k, theme.THEME_VARIABLES, p)
                self.assertRegex(x, r"^#[0-9a-f]{6}$", p)


if __name__ == "__main__":
    unittest.main()
