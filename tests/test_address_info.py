"""IP address information: PTR, VPN user, type, country/ISP."""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import address_info, config, finding_text  # noqa: E402


def _ptr(names):
    def gha(ip):
        if ip in names:
            return (names[ip], [], [ip])
        raise OSError("no PTR")
    def ghn(name):
        return (name, [], [ip for ip, j in names.items() if j == name])
    return gha, ghn


class TestAddresses(unittest.TestCase):

    def setUp(self):
        address_info._cache.clear()
        self._orig = getattr(config, "IP_INFO", {})
        config.IP_INFO = {}

    def tearDown(self):
        config.IP_INFO = self._orig
        address_info._cache.clear()

    def _s(self, names):
        gha, ghn = _ptr(names)
        return patch("socket.gethostbyaddr", gha), patch("socket.gethostbyname_ex", ghn)

    def test_vpn_user_from_ptr(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            self.assertEqual(address_info.describe("10.0.131.27", wait=True), "vpn-jnovak.example.com · VPN jnovak")

    def test_ptr_mismatch(self):
        def ghn(name):
            return (name, [], ["10.9.9.9"])
        with patch("socket.gethostbyaddr", lambda ip: ("vpn-x.example.com", [], [ip])), \
             patch("socket.gethostbyname_ex", ghn):
            d = address_info.describe("10.0.0.5", wait=True)
        self.assertIn("PTR nesouhlasí", d)
        self.assertNotIn("VPN x", d)  # an unverified PTR does not confirm the user

    def test_public_without_ptr_query(self):
        with patch("socket.gethostbyaddr") as gha, patch.object(address_info, "_geo", return_value={"country": "Czechia"}):
            d = address_info.describe("1.1.1.1", wait=True)
        gha.assert_not_called()  # the attacker must not learn that we are looking at them
        self.assertEqual(d, "veřejná · Czechia")

    def test_internal_without_ptr(self):
        a, b = self._s({})
        with a, b:
            self.assertEqual(address_info.describe("192.168.1.10", "en", wait=True), "internal")

    def test_enrich_skips_already_described(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            address_info.info("10.0.131.27", wait=True)
        t = address_info.enrich("root from 10.0.131.27 and 10.0.131.27 (already described)")
        self.assertEqual(t, "root from 10.0.131.27 (vpn-jnovak.example.com · VPN jnovak) and 10.0.131.27 (already described)")

    def test_ui_does_not_wait(self):
        with patch.object(address_info, "_pool") as pool:
            self.assertEqual(address_info.describe("10.1.2.3"), "")
        pool.submit.assert_called_once()

    def test_finding_text_enriches(self):
        a, b = self._s({"10.0.131.27": "vpn-jnovak.example.com"})
        with a, b:
            address_info.info("10.0.131.27", wait=True)
        self.assertIn("VPN jnovak", finding_text.text("Failed login from 10.0.131.27", "cs"))

    def test_disabled(self):
        config.IP_INFO = {"enabled": False}
        self.assertEqual(address_info.enrich("x 10.0.0.1"), "x 10.0.0.1")


if __name__ == "__main__":
    unittest.main()
