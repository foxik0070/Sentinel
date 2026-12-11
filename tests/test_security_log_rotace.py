"""Forenzni pohled musi cist i ZROTOVANE bezpecnostni logy.

Bez toho prisel o celou historii pri kazde rotaci: po pulnoci ukazoval
nulu automatickych reakci, i kdyz den predtim jich byly desitky. Rotace je
normalni provoz, ne vyjimka — nalezeno pri pouzivani.
"""
import gzip
import json
import os
import tempfile
import time
import unittest
from unittest import mock

import sys
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_forensics as sf  # noqa: E402


def _zapis(cesta, udalosti, zabalit=False):
    radky = "".join(json.dumps(u) + "\n" for u in udalosti)
    if zabalit:
        with gzip.open(cesta, "wt", encoding="utf-8") as f:
            f.write(radky)
    else:
        with open(cesta, "w", encoding="utf-8") as f:
            f.write(radky)


def _udalost(ts, host="h", event="new", **kw):
    z = {"ts": ts, "host": host, "event": event}
    z.update(kw)
    return z


class Zaklad(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "security.log")
        self.p = mock.patch.object(sf.config, "SECURITY_LOG_FILE", self.log,
                                   create=True)
        self.p.start()
        self.addCleanup(self.p.stop)
        self.addCleanup(self._uklid)

    def _uklid(self):
        for f in os.listdir(self.dir):
            try:
                os.unlink(os.path.join(self.dir, f))
            except OSError:
                pass
        os.rmdir(self.dir)


class TestRotace(Zaklad):
    def test_cte_aktualni_soubor(self):
        _zapis(self.log, [_udalost("2026-12-01T10:00:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_cte_i_zrotovany_soubor(self):
        """Jadro celeho souboru."""
        _zapis(self.log, [_udalost("2026-12-01T10:00:00")])
        _zapis(self.log + "-20261201",
               [_udalost("2026-11-30T14:19:00"), _udalost("2026-11-30T12:56:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 3)
        self.assertEqual(v["total_lines"], 3)
        self.assertEqual(len(v["files"]), 2)

    def test_prazdny_aktualni_a_plny_zrotovany(self):
        """Presne stav po rotaci: aktualni soubor je prazdny."""
        open(self.log, "w").close()
        _zapis(self.log + "-20261201", [_udalost("2026-11-30T14:19:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_cte_i_zabaleny(self):
        _zapis(self.log, [_udalost("2026-12-01T10:00:00")])
        _zapis(self.log + ".2.gz", [_udalost("2026-11-29T10:00:00")], zabalit=True)
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 2)

    def test_poradi_od_nejnovejsiho(self):
        """Nejnovejsi udalosti maji byt prvni, i kdyz je soubor starsi."""
        _zapis(self.log + "-20261201", [_udalost("2026-11-30T12:00:00", host="stary")])
        time.sleep(0.02)
        _zapis(self.log, [_udalost("2026-12-01T10:00:00", host="novy")])
        v = sf.read_security_log()
        self.assertEqual(v["events"][0]["host"], "novy")

    def test_limit_se_drzi_napric_soubory(self):
        _zapis(self.log, [_udalost("2026-12-01T10:00:%02d" % i) for i in range(5)])
        _zapis(self.log + "-20261201",
               [_udalost("2026-11-30T10:00:%02d" % i) for i in range(50)])
        v = sf.read_security_log(limit=7)
        self.assertEqual(len(v["events"]), 7)

    def test_filtr_podle_hosta_funguje_i_v_zrotovanem(self):
        _zapis(self.log, [_udalost("2026-12-01T10:00:00", host="a")])
        _zapis(self.log + "-20261201", [_udalost("2026-11-30T10:00:00", host="b")])
        v = sf.read_security_log(host="b")
        self.assertEqual(len(v["events"]), 1)
        self.assertEqual(v["events"][0]["host"], "b")

    def test_nic_neexistuje(self):
        v = sf.read_security_log()
        self.assertFalse(v["exists"])
        self.assertEqual(v["events"], [])

    def test_cizi_soubory_v_adresari_se_neberou(self):
        _zapis(self.log, [_udalost("2026-12-01T10:00:00")])
        _zapis(os.path.join(self.dir, "jiny.log"), [_udalost("2026-01-01T00:00:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_pokazeny_radek_se_preskoci(self):
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("{neni json\n")
            f.write(json.dumps(_udalost("2026-12-01T10:00:00")) + "\n")
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)


class TestAutomatickeReakce(Zaklad):
    def test_reakce_ze_zrotovaneho_souboru_se_najdou(self):
        """Presne to, co prestalo fungovat: po rotaci bylo v pohledu 0."""
        open(self.log, "w").close()
        _zapis(self.log + "-20261201", [
            _udalost("2026-11-30T14:19:56", host="h1",
                     auto_response_refused="rezim dry_run, nic se nespousti",
                     auto_response_plan={"playbook": "x", "would": ["a"]}),
            _udalost("2026-11-30T12:56:33", host="h2", event="auto_response",
                     playbook="x", steps=["a"]),
        ])
        v = sf.auto_responses()
        self.assertEqual(v["count"], 2)
        self.assertEqual(len([x for x in v["items"] if not x["executed"]]), 1)
        self.assertEqual(len([x for x in v["items"] if x["executed"]]), 1)


if __name__ == "__main__":
    unittest.main()
