"""Single sign-on to Alert: the signed one-time ticket and the route that issues it."""
import base64
import json
import os
import time
import unittest
from unittest import mock

from sentinel import config, sso


class TicketTest(unittest.TestCase):
    SECRET = "x" * 40

    def test_roundtrip(self):
        t = sso.issue("anna", "admin", self.SECRET, ttl=60, now=1000)
        d = sso.verify(t, self.SECRET, now=1010)
        self.assertEqual((d["u"], d["r"], d["aud"]), ("anna", "admin", "sentinel-alert"))

    def test_expired(self):
        t = sso.issue("anna", "admin", self.SECRET, ttl=60, now=1000)
        self.assertIsNone(sso.verify(t, self.SECRET, now=1000 + 61 + sso.SKEW))

    def test_wrong_secret_and_tampering(self):
        t = sso.issue("anna", "viewer", self.SECRET, ttl=60, now=1000)
        self.assertIsNone(sso.verify(t, "y" * 40, now=1001))
        head, body, sig = t.split(".")
        forged = json.loads(base64.urlsafe_b64decode(body + "=="))
        forged["r"] = "admin"
        body2 = base64.urlsafe_b64encode(json.dumps(forged, separators=(",", ":")).encode()).rstrip(b"=").decode()
        self.assertIsNone(sso.verify(".".join((head, body2, sig)), self.SECRET, now=1001))

    def test_garbage(self):
        for bad in ("", "x", "a.b", "v1.a.b.c", None, "v1." + "A" * 5000):
            self.assertIsNone(sso.verify(bad, self.SECRET, now=1))

    def test_each_ticket_is_unique(self):
        a = sso.issue("anna", "admin", self.SECRET, now=1)
        b = sso.issue("anna", "admin", self.SECRET, now=1)
        self.assertNotEqual(a, b)

    def test_role_mapping(self):
        self.assertEqual(sso.alert_role("superadmin"), "admin")
        self.assertEqual(sso.alert_role("admin"), "admin")
        for r in ("viewer", "operator", "", None, "whatever"):
            self.assertEqual(sso.alert_role(r), "viewer")

    def test_weak_secret_is_refused(self):
        with self.assertRaises(ValueError):
            sso.issue("anna", "admin", "short", now=1)


class RouteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.test_routes import _create_test_app
        from sentinel.routes import sso as sso_routes
        from sentinel import state
        cls._orig_db = state.DB_FILE
        cls.app, cls.tmp = _create_test_app()
        cls.app.register_blueprint(sso_routes.create_blueprint(cls.app.sentinel_service))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        from sentinel import state
        state.DB_FILE = cls._orig_db      # the test app points the shared module at a temp database
        try:
            os.unlink(cls.tmp)
        except OSError:
            pass

    def _h(self):
        creds = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        return {"Authorization": f"Basic {creds}"}

    def _cfg(self, **kw):
        base = dict(SSO_ENABLED=True, SSO_SECRET="s" * 40, SSO_TTL=60, ALERT_URL="https://alert.example.org")
        base.update(kw)
        return mock.patch.multiple(config, create=True, **base)

    def test_disabled_is_404(self):
        with self._cfg(SSO_ENABLED=False):
            self.assertEqual(self.client.get("/api/sso/alert", headers=self._h()).status_code, 404)

    def test_without_alert_url_or_secret_is_404(self):
        with self._cfg(ALERT_URL=""):
            self.assertEqual(self.client.get("/api/sso/alert", headers=self._h()).status_code, 404)
        with self._cfg(SSO_SECRET=""):
            self.assertEqual(self.client.get("/api/sso/alert", headers=self._h()).status_code, 404)

    def test_requires_login(self):
        with self._cfg():
            r = self.client.get("/api/sso/alert")
            self.assertIn(r.status_code, (401, 302, 403))
            self.assertNotIn("ticket=", r.headers.get("Location", ""))

    def test_redirects_with_a_valid_ticket(self):
        with self._cfg():
            r = self.client.get("/api/sso/alert", headers=self._h())
        self.assertEqual(r.status_code, 302)
        loc = r.headers["Location"]
        self.assertTrue(loc.startswith("https://alert.example.org/sso?ticket="))
        t = loc.split("ticket=", 1)[1]
        d = sso.verify(t, "s" * 40)
        self.assertEqual(d["u"], config.WEB_USER)
        self.assertEqual(r.headers.get("Cache-Control"), "no-store")

    def test_json_mode_for_the_ui(self):
        with self._cfg():
            r = self.client.get("/api/sso/alert?format=json", headers=self._h())
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["url"].startswith("https://alert.example.org/sso?ticket="))

    def test_status(self):
        with self._cfg():
            self.assertTrue(self.client.get("/api/sso/status", headers=self._h()).get_json()["available"])
        with self._cfg(SSO_ENABLED=False):
            self.assertFalse(self.client.get("/api/sso/status", headers=self._h()).get_json()["available"])


if __name__ == "__main__":
    unittest.main()
