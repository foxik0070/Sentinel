"""Seskupovani osobnich notifikaci: serie hlaseni nesmi znamenat serii zprav."""
import unittest
from unittest import mock

from sentinel import notifier


class Seskupovani(unittest.TestCase):
    def setUp(self):
        notifier._skupiny.clear()
        self.odeslano = []
        self.fn = lambda ti, bo: self.odeslano.append((ti, bo))
        # timer nespoustime — vyprazdneni volame rucne
        self.p = mock.patch.object(notifier.threading, "Timer")
        self.p.start()

    def tearDown(self):
        self.p.stop()
        notifier._skupiny.clear()

    def _posli(self, n, sev="medium", cil=("alice", "ha")):
        for i in range(n):
            notifier._posli_cili(cil, self.fn, f"T{i}", f"[h] zprava {i}", sev)

    def test_prvni_hned_dalsi_v_jedne_zprave(self):
        self._posli(20)
        self.assertEqual(len(self.odeslano), 1, "prvni odchazi hned, zbytek ceka")
        notifier._vyprazdni_skupinu(("alice", "ha"))
        self.assertEqual(len(self.odeslano), 2)
        self.assertIn("19 hlášení", self.odeslano[1][0])
        self.assertIn("a dalších 4", self.odeslano[1][1])

    def test_jedina_cekajici_jde_beze_zmeny(self):
        self._posli(2)
        notifier._vyprazdni_skupinu(("alice", "ha"))
        self.assertEqual([t for t, _ in self.odeslano], ["T0", "T1"])

    def test_critical_hned_ale_s_limitem(self):
        self._posli(10, sev="critical")
        self.assertEqual(len(self.odeslano), notifier.SKUPINA_CRITICAL_HNED)

    def test_cile_jsou_oddelene(self):
        self._posli(3, cil=("alice", "ha"))
        self._posli(3, cil=("bob", "ha"))
        self.assertEqual(len(self.odeslano), 2, "kazdy cil ma vlastni okno")

    def test_po_okne_zase_hned(self):
        self._posli(1)
        notifier._skupiny[("alice", "ha")]["od"] -= notifier.SKUPINA_OKNO_S + 1
        self._posli(1)
        self.assertEqual(len(self.odeslano), 2)


if __name__ == "__main__":
    unittest.main()
