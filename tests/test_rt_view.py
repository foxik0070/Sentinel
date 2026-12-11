"""RT tikety jako tabulka: parsovani, souhrn a escapovani predmetu
(predmet pise kdokoli zvenku, kdo posle e-mail do RT)."""
import json
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import rt_view  # noqa: E402


def _i(tid, queue, status, subj, owner, age, sla=""):
    return {"key": f"RT|{queue}|{tid}", "severity": "high",
            "last_line": f"RT #{tid} [{queue}] {status}: {subj} | Owner: {owner} | Age: {age}h{sla}",
            "details": json.dumps({"rt_url": f"https://rt.example.org/Ticket/Display.html?id={tid}"})}


class TestRt(unittest.TestCase):
    def test_parsovani(self):
        t = rt_view.rozparsuj(_i(81714, "Support", "OPEN", "Nejde login", "Nobody", 30.5, " | SLA BREACH (404.8h over)"))
        self.assertEqual((t["id"], t["queue"], t["status"], t["owner"], t["age"], t["sla_over"]),
                         ("81714", "Support", "open", "Nobody", 30.5, 404.8))
        self.assertTrue(t["url"].endswith("id=81714"))

    def test_souhrn_a_skryte_fronty(self):
        h = rt_view.render([_i(1, "Support", "NEW", "a", "Nobody", 5, " | SLA BREACH (1.0h over)"),
                            _i(2, "Support", "OPEN", "b", "jan", 100, " | SLA: 3.0h left"),
                            _i(3, "IT", "OPEN", "skryta", "x", 1)], lambda i: "")
        self.assertEqual(h.count("class='rt-row'"), 2, "fronta IT je skryta")
        self.assertIn(">2</div><div style='font-size:.72em;color:var(--text-muted);' data-i18n='sv_rt_tickets'>tiketů", h)
        self.assertIn("nepřiřazené", h)

    def test_predmet_je_escapovany(self):
        h = rt_view.render([_i(9, "Support", "NEW", "<script>alert(1)</script>", "Nobody", 1)], lambda i: "")
        self.assertNotIn("<script>", h)
        self.assertIn("&lt;script&gt;", h)

    def test_odkaz_nahore_jako_z_get_active_issues(self):
        i = _i(5, "Support", "NEW", "x", "Nobody", 1)
        i.pop("details"); i["rt_url"] = "https://rt.example.org/Ticket/Display.html?id=5"
        self.assertTrue(rt_view.rozparsuj(i)["url"].endswith("id=5"))


if __name__ == "__main__":
    unittest.main()
