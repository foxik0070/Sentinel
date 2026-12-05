"""Sdileny registracni token nesmi umoznit vydavat se za jiny stroj.

Driv: pro uz registrovany hostname se dosadil jeho ulozeny token a overeni
proslo — kdo znal AUTO_REGISTER_TOKEN, mohl posilat data za libovolny stroj.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

SDILENY = "s" * 48


class TestAutoRegistrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.c = cls.app.test_client()
        cls._p = patch.object(config, "AUTO_REGISTER_TOKEN", SDILENY)
        cls._p.start()

    @classmethod
    def tearDownClass(cls):
        cls._p.stop()
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _ingest(self, host, token):
        with patch("sentinel.utils.security.check_rate_limit", return_value=True):
            return self.c.post("/api/v1/agent/ingest", json={"hostname": host, "events": []},
                               headers={"Authorization": "Bearer " + token})

    def test_novy_stroj_dostane_vlastni_token(self):
        r = self._ingest("novy-stroj", SDILENY)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        vlastni = r.get_json().get("issued_token")
        self.assertTrue(vlastni and vlastni != SDILENY)
        # po ohlaseni vlastnim tokenem sdileny pro tento stroj neplati
        self.assertEqual(self._ingest("novy-stroj", vlastni).status_code, 200)
        self.assertEqual(self._ingest("novy-stroj", SDILENY).status_code, 401,
                         "sdileny token po prevzeti vlastniho nesmi projit")

    def test_vlastni_token_nevraci_issued(self):
        r = self._ingest("druhy-stroj", SDILENY)
        vlastni = r.get_json()["issued_token"]
        r2 = self._ingest("druhy-stroj", vlastni)
        self.assertNotIn("issued_token", r2.get_json())

    def test_neplatny_hostname(self):
        self.assertEqual(self._ingest("../etc/passwd", SDILENY).status_code, 401)

    def test_cizi_token_neprojde(self):
        self._ingest("treti-stroj", SDILENY)
        self.assertEqual(self._ingest("treti-stroj", "x" * 64).status_code, 401)


if __name__ == "__main__":
    unittest.main()
