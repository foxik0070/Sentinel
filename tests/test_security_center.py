"""Security Center: posture from agents, flags, risk level, admin-only API."""
import base64
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, security_center as sc, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
GOOD = {"os": {"id": "debian", "version": "13", "name": "Debian 13", "eol": "supported", "eol_date": "2030-06-30"}, "kernel": "6.1", "uptime_s": 5,
        "reboot_required": False, "firewall": "nftables", "fail2ban": {"running": True, "jails": 1, "banned": 0},
        "ssh": {"permit_root_login": "no", "password_auth": "no", "empty_passwords": "no", "port": "22"}, "accounts": {"no_password": [], "uid0": []}}
BAD = {"os": {"id": "debian", "version": "10", "name": "Debian 10", "eol": "eol", "eol_date": "2024-06-30"}, "kernel": "4.19", "uptime_s": 5,
       "reboot_required": True, "firewall": "none", "fail2ban": {"running": False, "jails": 0, "banned": 0},
       "ssh": {"permit_root_login": "yes", "password_auth": "yes", "empty_passwords": "no", "port": "22"}, "accounts": {"no_password": ["bob"], "uid0": []}}


class TestFlags(unittest.TestCase):
    def test_a_good_machine_is_fine_and_a_bad_one_is_high(self):
        self.assertEqual(sc.flags(GOOD), [])
        self.assertEqual(sc.level([])[1], "ok")
        fl = sc.flags(BAD, {"kev": 1, "critical": 2})
        for f in ("eol", "root_ssh", "pw_ssh", "no_pw", "no_firewall", "no_fail2ban", "reboot", "kev", "critical_cve"):
            self.assertIn(f, fl)
        self.assertEqual(sc.level(fl)[1], "high")

    def test_levels(self):
        self.assertEqual(sc.level(["reboot"]), (1, "low"))
        self.assertEqual(sc.level(["eol"])[1], "medium")
        self.assertEqual(sc.level(["eol", "kev"])[1], "high")

    def test_unknown_values_never_count_as_good_or_bad(self):
        self.assertEqual(sc.flags({}), ["no_fail2ban"])                 # an empty picture claims nothing but the missing fail2ban
        self.assertEqual(sc.flags({"os": {"eol": "unknown"}, "ssh": {"permit_root_login": "prohibit-password"}, "firewall": "ufw", "fail2ban": {"running": True}}), [])


class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.host, self.token = "posture-host-01", "p" * 64
        state.register_new_agent(self.host, self.token)
        base = os.path.splitext(state.DB_FILE)[0] + "_vulns.db"
        for suf in ("", "-wal", "-shm"):
            try:
                os.unlink(base + suf)
            except OSError:
                pass

    def _admin(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def _send(self, posture):
        with mock.patch("threading.Thread"):
            r = self.client.post(PATH, json={"hostname": self.host, "events": [], "posture": posture}, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def _mine(self):
        o = self.client.get("/api/security_center", headers=self._admin()).get_json()
        return [h for h in o["hosts"] if h["host"] == self.host], o

    def test_posture_is_stored_judged_and_listed(self):
        self._send({"hash": "a", "data": BAD})
        mine, o = self._mine()
        self.assertEqual((len(mine), mine[0]["level"], "eol" in mine[0]["flags"]), (1, "high", True))
        self.assertGreaterEqual(o["tiles"]["eol"], 1)
        self._send({"hash": "b", "data": GOOD})
        mine, _ = self._mine()
        self.assertEqual((mine[0]["level"], mine[0]["flags"]), ("ok", []))

    def test_hash_only_keeps_the_stored_data_and_garbage_is_ignored(self):
        self._send({"hash": "a", "data": BAD})
        self._send({"hash": "a"})
        self.assertEqual(self._mine()[0][0]["level"], "high")
        for bad in ({"hash": "z", "data": "x"}, {"hash": "z", "data": {"x": "y" * 30000}}, [], "x"):
            self._send(bad if isinstance(bad, dict) else {})
        self.assertEqual(self._mine()[0][0]["level"], "high")

    def test_vulnerability_results_raise_the_risk(self):
        self._send({"hash": "a", "data": GOOD})
        c = vulndb._conn()
        with c:
            c.execute("INSERT INTO host_vulns VALUES (?,?,?,?,?,?,?,?,?,?,?)", (self.host, "CVE-2099-1", "A", "p", "1", "2", "critical", 1, 0, None, ""))
        c.close()
        mine, _ = self._mine()
        self.assertIn("kev", mine[0]["flags"]); self.assertEqual(mine[0]["level"], "high")

    def test_only_administrators(self):
        self._send({"hash": "a", "data": GOOD})
        self.assertIn(self.client.get("/api/security_center").status_code, (401, 302))
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            self.assertEqual(self.client.get("/api/security_center", headers=h).status_code, 403)


if __name__ == "__main__":
    unittest.main()
