"""Lokalni ucty v UI: bcrypt, sila hesla, role v user_roles, config ucet chraneny."""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, local_users, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

SILNE = "Kx7#mPq2vR9!wL"


class TestLocalUsers(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        cls.k_super = state.create_api_key('lu-super', 'admin', None, 'tester')
        cls.k_admin = state.create_api_key('lu-admin', 'write', None, 'tester')

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def _h(self, k=None):
        return {'X-API-Key': k or self.k_super}

    def _post(self, url, body, k=None):
        return self.client.post(url, json=body, headers=self._h(k))

    def test_jen_superadmin(self):
        self.assertEqual(self.client.get('/api/local_users', headers=self._h(self.k_admin)).status_code, 403)
        self.assertEqual(self._post('/api/local_users', {"username": "x1", "password": SILNE}, self.k_admin).status_code, 403)

    def test_zalozeni_prihlaseni_a_role(self):
        r = self._post('/api/local_users', {"username": "jnovak", "password": SILNE, "role": "admin"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(auth.check_auth("jnovak", SILNE), "admin")
        self.assertIsNone(auth.check_auth("jnovak", "spatne-heslo-123"))
        u = {x["username"]: x for x in self.client.get('/api/local_users', headers=self._h()).get_json()["users"]}
        self.assertEqual(u["jnovak"]["role"], "admin")
        self.assertNotIn("password_hash", u["jnovak"])

    def test_slabe_heslo_odmitnuto(self):
        for heslo in ("kratke1!A", "vsechnomalymapismen", "Jnovak2Heslo!x"):
            r = self._post('/api/local_users', {"username": "slaby", "password": heslo.replace("Jnovak", "slaby")})
            self.assertEqual(r.status_code, 400, heslo)
        self.assertIsNone(local_users.kontrola_hesla("x" * 20 + "ABCDEFGH"))     # dlouhe staci

    def test_jmeno_config_uctu_nejde(self):
        r = self._post('/api/local_users', {"username": config.WEB_USER, "password": SILNE})
        self.assertEqual(r.status_code, 400)

    def test_zakazani_smazani_reset(self):
        self._post('/api/local_users', {"username": "docasny", "password": SILNE, "role": "viewer"})
        self._post('/api/local_users/docasny/enabled', {"enabled": False})
        self.assertIsNone(auth.check_auth("docasny", SILNE))
        self._post('/api/local_users/docasny/enabled', {"enabled": True})
        nove = "Nn8$tYu4oP1&zQ"
        self.assertEqual(self._post('/api/local_users/docasny/password', {"password": nove}).status_code, 200)
        self.assertIsNone(auth.check_auth("docasny", SILNE))
        self.assertEqual(auth.check_auth("docasny", nove), "viewer")
        self.assertEqual(self.client.delete('/api/local_users/docasny', headers=self._h()).status_code, 200)
        self.assertIsNone(auth.check_auth("docasny", nove))

    def test_hash_ne_heslo(self):
        self._post('/api/local_users', {"username": "hashtest", "password": SILNE})
        conn = state._get_conn()
        try:
            h = conn.execute("SELECT password_hash FROM local_users WHERE username='hashtest'").fetchone()[0]
        finally:
            conn.close()
        self.assertTrue(h.startswith("$2") and SILNE not in h)


if __name__ == '__main__':
    unittest.main()
