"""Informace k IP adresam: PTR, uzivatel VPN, typ, zeme/ISP."""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import adresy, config, nalezy_text  # noqa: E402


def _ptr(jmena):
    def gha(ip):
        if ip in jmena:
            return (jmena[ip], [], [ip])
        raise OSError("bez PTR")
    def ghn(jmeno):
        return (jmeno, [], [ip for ip, j in jmena.items() if j == jmeno])
    return gha, ghn


class TestAdresy(unittest.TestCase):

    def setUp(self):
        adresy._cache.clear()
        self._orig = getattr(config, "IP_INFO", {})
        config.IP_INFO = {}

    def tearDown(self):
        config.IP_INFO = self._orig
        adresy._cache.clear()

    def _s(self, jmena):
        gha, ghn = _ptr(jmena)
        return patch("socket.gethostbyaddr", gha), patch("socket.gethostbyname_ex", ghn)

    def test_vpn_uzivatel_z_ptr(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            self.assertEqual(adresy.popis("10.0.131.27", cekat=True), "vpn-jnovak.example.com · VPN jnovak")

    def test_ptr_nesouhlasi(self):
        def ghn(jmeno):
            return (jmeno, [], ["10.9.9.9"])
        with patch("socket.gethostbyaddr", lambda ip: ("vpn-x.example.com", [], [ip])), \
             patch("socket.gethostbyname_ex", ghn):
            d = adresy.popis("10.0.0.5", cekat=True)
        self.assertIn("PTR nesouhlasí", d)
        self.assertNotIn("VPN x", d)  # neovereny PTR uzivatele nepotvrzuje

    def test_verejna_bez_ptr_dotazu(self):
        with patch("socket.gethostbyaddr") as gha, patch.object(adresy, "_geo", return_value={"country": "Czechia"}):
            d = adresy.popis("1.1.1.1", cekat=True)
        gha.assert_not_called()  # utocnik se nesmi dozvedet, ze se na nej divame
        self.assertEqual(d, "veřejná · Czechia")

    def test_interni_bez_ptr(self):
        a, b = self._s({})
        with a, b:
            self.assertEqual(adresy.popis("192.168.1.10", "en", cekat=True), "internal")

    def test_obohat_preskoci_uz_popsane(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            adresy.info("10.0.131.27", cekat=True)
        t = adresy.obohat("root z 10.0.131.27 a 10.0.131.27 (uz popsano)")
        self.assertEqual(t, "root z 10.0.131.27 (vpn-jnovak.example.com · VPN jnovak) a 10.0.131.27 (uz popsano)")

    def test_ui_neceka(self):
        with patch.object(adresy, "_pool") as pool:
            self.assertEqual(adresy.popis("10.1.2.3"), "")
        pool.submit.assert_called_once()

    def test_nalezy_text_obohati(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            adresy.info("10.0.131.27", cekat=True)
        self.assertIn("VPN jnovak", nalezy_text.text("Failed login from 10.0.131.27", "cs"))

    def test_vypnuto(self):
        config.IP_INFO = {"enabled": False}
        self.assertEqual(adresy.obohat("x 10.0.0.1"), "x 10.0.0.1")


if __name__ == "__main__":
    unittest.main()
