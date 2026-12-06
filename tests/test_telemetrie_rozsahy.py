"""Telemetrie: hodnota v normalnim rozsahu neni anomalie (napr. napeti site)."""
import unittest

from sentinel import config, state_issues


class NormalniRozsahy(unittest.TestCase):
    R = [{"metric": "*voltage*", "min": 207, "max": 253}]

    def test_bezne_napeti_neni_anomalie(self):
        for v in (207, 215.0, 225, 253):
            self.assertTrue(state_issues._v_normalnim_rozsahu("sensor.kitchen_power_voltage", v, self.R), v)

    def test_mimo_rozsah_se_dal_vyhodnocuje(self):
        self.assertFalse(state_issues._v_normalnim_rozsahu("sensor.kitchen_power_voltage", 195, self.R))
        self.assertFalse(state_issues._v_normalnim_rozsahu("sensor.board_12v_voltage", 11.9, self.R))

    def test_jina_metrika_neni_dotcena(self):
        self.assertFalse(state_issues._v_normalnim_rozsahu("cpu_temp", 220, self.R))

    def test_vychozi_config(self):
        self.assertTrue(state_issues._v_normalnim_rozsahu("x_voltage", 230, config.TELEMETRY_NORMAL_RANGES))

    def test_vadne_pravidlo_neshodi(self):
        self.assertFalse(state_issues._v_normalnim_rozsahu("x_voltage", 230, [{"metric": "*voltage*", "min": "abc"}]))


if __name__ == "__main__":
    unittest.main()
