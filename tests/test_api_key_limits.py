"""Rate limit per API key and scope: one key cannot flood Sentinel, other keys and users are not affected."""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestKeyLimits(unittest.TestCase):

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
        utils.security._key_history.clear()
        self._saved = dict(config.SECURITY)

    def tearDown(self):
        config.SECURITY.clear(); config.SECURITY.update(self._saved)

    def test_window_counts_per_key_and_scope(self):
        config.SECURITY['api_key_rate_limits'] = {'read': 3, 'write': 2}
        sec = utils.security
        self.assertEqual([sec.check_key_rate_limit(1, 'read')[0] for _ in range(4)], [True, True, True, False])
        self.assertTrue(sec.check_key_rate_limit(2, 'read')[0])                 # another key is not affected
        self.assertEqual([sec.check_key_rate_limit(3, 'write')[0] for _ in range(3)], [True, True, False])
        self.assertEqual(sec.check_key_rate_limit(1, 'read')[1], 3)

    def test_zero_means_unlimited_and_junk_falls_back_to_the_default(self):
        config.SECURITY['api_key_rate_limits'] = {'read': 0, 'write': 'many'}
        for _ in range(50):
            self.assertTrue(utils.security.check_key_rate_limit(9, 'read')[0])
        self.assertEqual(utils.security.check_key_rate_limit(8, 'write')[1], utils.SecurityManager.API_KEY_LIMITS['write'])

    def test_window_slides(self):
        config.SECURITY['api_key_rate_limits'] = {'read': 1}
        sec = utils.security
        self.assertTrue(sec.check_key_rate_limit(5, 'read')[0])
        self.assertFalse(sec.check_key_rate_limit(5, 'read')[0])
        sec._key_history[5][0] -= 61                                             # a minute later
        self.assertTrue(sec.check_key_rate_limit(5, 'read')[0])

    def test_root_scope_is_the_strictest_by_default(self):
        d = utils.SecurityManager.API_KEY_LIMITS
        self.assertLess(d['read:root'], d['read'])

    def test_http_request_over_the_limit_gets_429_and_is_counted_once(self):
        # the key is recognised both before the request and in the decorator: still ONE hit per request
        import hashlib
        raw = "k" * 48
        conn = state._get_conn()
        try:
            conn.execute("DELETE FROM api_keys WHERE name='limit-test'")
            conn.execute("INSERT INTO api_keys (name, key_hash, scope, created_at) VALUES ('limit-test', ?, 'read', datetime('now'))",
                         (state._hash_api_key(raw),))
            conn.commit()
        finally:
            conn.close()
        config.SECURITY['api_key_rate_limits'] = {'read': 3}
        codes = [self.client.get('/api/status_check', headers={'X-API-Key': raw}).status_code for _ in range(5)]
        self.assertEqual(codes[:3].count(429), 0, codes)
        self.assertEqual(codes[3:], [429, 429], codes)
        r = self.client.get('/api/status_check', headers={'X-API-Key': raw})
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.headers.get('Retry-After'), '30')
        self.assertIn('limit_per_minute', r.get_json())


if __name__ == "__main__":
    unittest.main()
