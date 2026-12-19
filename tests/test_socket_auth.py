"""Socket.IO and /api/root_audit behind login.

The connection carries alert text and private messages, so without a valid
session or API key it is refused. /api/root_audit follows the same rule as the
ROOT channel: admin, superadmin or a read key with the read:root scope.
"""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestSocketAuth(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.socketio = cls.app.sentinel_service.socketio

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def _sock(self, **kw):
        return self.socketio.test_client(self.app, **kw)

    def test_anonymous_connection_refused(self):
        c = self._sock()
        self.assertFalse(c.is_connected())

    def test_invalid_key_refused(self):
        c = self._sock(headers={'X-API-Key': 'neplatny-klic'})
        self.assertFalse(c.is_connected())

    def test_valid_key_in_header(self):
        key = state.create_api_key('sock-read', 'read', None, 'tester')
        c = self._sock(headers={'X-API-Key': key})
        self.assertTrue(c.is_connected())
        c.disconnect()

    def test_valid_key_in_auth_payload(self):
        key = state.create_api_key('sock-auth', 'read', None, 'tester')
        c = self._sock(auth={'api_key': key})
        self.assertTrue(c.is_connected())
        c.disconnect()

    def test_basic_wrong_password_refused(self):
        import base64
        h = 'Basic ' + base64.b64encode(b'nikdo:spatne').decode()
        self.assertFalse(self._sock(headers={'Authorization': h}).is_connected())

    def test_basic_correct_password(self):
        import base64
        from sentinel import config
        h = 'Basic ' + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        c = self._sock(headers={'Authorization': h})
        self.assertTrue(c.is_connected())
        c.disconnect()

    def test_session_lets_in(self):
        flask_client = self.app.test_client()
        state.session_register('suuid-sock-1', 'tester', 'viewer', '127.0.0.1', 'ua')
        with flask_client.session_transaction() as s:
            s['user'] = 'tester'
            s['role'] = 'viewer'
            s['_suuid'] = 'suuid-sock-1'
        c = self._sock(flask_test_client=flask_client)
        self.assertTrue(c.is_connected())
        c.disconnect()

    def test_unregistered_session_rejected(self):
        # A signed cookie whose login is no longer in the DB (logout, revocation,
        # password reset) must not connect — also after a restart (empty blacklist).
        from sentinel import auth
        flask_client = self.app.test_client()
        state.session_register('suuid-sock-2', 'tester', 'viewer', '127.0.0.1', 'ua')
        state.session_remove('suuid-sock-2')
        auth._REVOKED_SESSIONS.discard('suuid-sock-2')
        auth._SESSION_OK_TS.pop('suuid-sock-2', None)
        with flask_client.session_transaction() as s:
            s['user'] = 'tester'
            s['role'] = 'viewer'
            s['_suuid'] = 'suuid-sock-2'
        c = self._sock(flask_test_client=flask_client)
        self.assertFalse(c.is_connected())

    def test_private_message_sent_only_by_admin(self):
        target = self._sock(headers={'X-API-Key': state.create_api_key('sock-target', 'read', None, 't')})
        target.emit('join_private', {'room_id': 'room-x'})
        reader = self._sock(headers={'X-API-Key': state.create_api_key('sock-v', 'read', None, 't')})
        reader.emit('send_private_msg', {'target': 'room-x', 'message': 'hello'})
        self.assertEqual([m for m in target.get_received() if m['name'] == 'receive_private_msg'], [])
        admin = self._sock(headers={'X-API-Key': state.create_api_key('sock-w', 'write', None, 't')})
        admin.emit('send_private_msg', {'target': 'room-x', 'message': 'hello'})
        self.assertEqual(len([m for m in target.get_received() if m['name'] == 'receive_private_msg']), 1)
        for c in (target, reader, admin):
            c.disconnect()


class TestNewIssueEvent(unittest.TestCase):
    """A new finding goes to logged-in connections; the ROOT channel only to superadmins."""

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.svc = cls.app.sentinel_service

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def _sock(self, scope):
        key = state.create_api_key(f'ni-{scope}-{os.urandom(3).hex()}', scope, None, 't')
        return self.svc.socketio.test_client(self.app, headers={'X-API-Key': key})

    def _new(self, c):
        return [m for m in c.get_received() if m['name'] == 'new_issue']

    def test_broadcast_by_role(self):
        from sentinel.chat_service import ChatService
        reader, sa = self._sock('read'), self._sock('admin')
        ChatService._emit_frontend_item(self.svc, {"type": "new_issue", "key": "K|h|x",
                                                   "channel_type": "INFRA", "host": "h"})
        ChatService._emit_frontend_item(self.svc, {"type": "new_issue", "key": "ROOT|h|y",
                                                   "channel_type": "ROOT", "host": "h"})
        self.assertEqual([m['args'][0]['key'] for m in self._new(reader)], ["K|h|x"])
        self.assertEqual([m['args'][0]['key'] for m in self._new(sa)], ["K|h|x", "ROOT|h|y"])
        reader.disconnect(); sa.disconnect()


class TestRootAuditAccess(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def _get(self, scope):
        key = state.create_api_key(f'ra-{scope}', scope, None, 'tester')
        return self.client.get('/api/root_audit', headers={'X-API-Key': key})

    def test_reader_denied(self):
        self.assertEqual(self._get('read').status_code, 403)

    def test_read_root_allowed(self):
        self.assertEqual(self._get('read:root').status_code, 200)

    def test_admin_allowed(self):
        self.assertEqual(self._get('write').status_code, 200)

    def test_openapi_from_real_routes(self):
        key = state.create_api_key('oa-read', 'read', None, 'tester')
        r = self.client.get('/api/openapi.json', headers={'X-API-Key': key})
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d['openapi'], '3.0.3')
        self.assertIn('/api/root_audit', d['paths'])
        self.assertIn('get', d['paths']['/api/root_audit'])

    def test_audit_trail_works(self):
        # It used to read the non-existent table config_audit and always returned 500.
        key = state.create_api_key('at-write', 'write', None, 'tester')
        r = self.client.get('/api/admin/audit_trail', headers={'X-API-Key': key})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertIn('events', r.get_json())


if __name__ == '__main__':
    unittest.main()
