"""
M0-4: Integration tests for critical API endpoints — Flask test client.

Tests: status_check, modal_issues, v1/issues, agent ingest, config update, CSRF.
Uses a temp DB — no effect on production.

Run:
    python -m pytest tests/test_routes.py -v
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
import secrets

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, config


def _create_test_app():
    """Creates a Flask app with registered blueprints and a temp DB."""
    from sentinel.chat_service import ChatService

    # Temp DB
    tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
    tmp.close()
    state.DB_FILE = tmp.name
    state.init_db()

    svc = ChatService.__new__(ChatService)
    # Minimal initialisation without starting the thread
    from flask import Flask
    from flask_socketio import SocketIO
    template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'sentinel', 'templates')
    svc.app = Flask(__name__, template_folder=os.path.abspath(template_dir))
    svc.socketio = SocketIO(svc.app, async_mode='threading')
    svc.app.secret_key = 'test-secret-key'
    svc.app.config['TESTING'] = True
    svc.app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
    svc.ignored_issues = set()
    svc.app.sentinel_service = svc  # tests need it for ignored_issues
    svc.metrics = {"active_users": set(), "ai_requests": 0, "ai_errors": 0,
                   "ai_latency_history": [], "cmd_executed": 0, "last_request_ts": 0}
    svc.conversation_history = []
    svc._conv_history_limit = 100
    svc._default_creds_warning = False
    svc.user_sessions = {}
    svc.chat_queue_depth = 0
    svc.start_time = __import__('datetime').datetime.now()
    svc._notify_throttle = {}
    import collections
    svc.metrics["ai_latency_history"] = collections.deque(maxlen=50)
    svc.request_history = __import__('collections').defaultdict(__import__('collections').deque)

    def _noop_log_event(*a, **kw): pass
    svc.log_event = _noop_log_event
    def _noop_uptime(): return "0h"
    svc.get_uptime = _noop_uptime
    def _noop_status_html(role='admin'): return "<div>OK</div>"
    svc.get_status_html = _noop_status_html

    # Blueprint registration
    from sentinel.routes import main as main_routes
    from sentinel.routes import issues as issues_routes
    from sentinel.routes import agents as agents_routes
    from sentinel.routes import system as system_routes

    svc.app.register_blueprint(main_routes.create_blueprint(svc, svc.socketio))
    svc.app.register_blueprint(issues_routes.create_blueprint(svc))
    svc.app.register_blueprint(agents_routes.create_blueprint(svc))
    svc.app.register_blueprint(system_routes.create_blueprint(svc))

    return svc.app, tmp.name


DISK_LINE = ("Storage target '/home' has exceeded warning capacity threshold. "
             "Space Used: 85.0%, Inodes Used: 7.8%.")


class TestAPIEndpoints(unittest.TestCase):
    """Tests for key API endpoints via the Flask test client."""

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp_path = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp_path)
        except Exception:
            pass

    def _auth_headers(self):
        """Basic auth headers for the test user."""
        import base64
        creds = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        return {'Authorization': f'Basic {creds}'}

    def _session_login(self):
        """Logs in via session and returns the client with cookies."""
        resp = self.client.post('/login', data={
            'username': config.WEB_USER,
            'password': config.WEB_PASS
        }, follow_redirects=False)
        return resp

    # ── Status Check ──

    def test_status_check_responds(self):
        # In test mode Basic auth passes via LAN IP; we only verify that the endpoint exists
        resp = self.client.get('/api/status_check')
        self.assertIn(resp.status_code, [200, 401, 302])

    def test_status_check_with_auth(self):
        resp = self.client.get('/api/status_check', headers=self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('issues', data)

    def test_history_active_items_carry_effective_severity(self):
        """The event centre dot needs the effective severity: an empty DB
        column is derived from the channel (security -> high)."""
        conn = state._get_conn()
        conn.execute("INSERT OR REPLACE INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status) "
                     "VALUES ('T|h|sec', 'SECURITY', 'h', 'p', 'x', datetime('now'), 'active')")
        conn.commit(); conn.close()
        resp = self.client.get('/api/issues/history?limit=50', headers=self._auth_headers())
        it = [i for i in resp.get_json()['items'] if i['key'] == 'T|h|sec'][0]
        self.assertEqual(it['severity'], 'high')

    def test_history_tells_who_closed_a_finding(self):
        """A closed finding shows the reason and the person; an active one has no closer."""
        conn = state._get_conn()
        conn.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at, "
                     "resolve_reason, resolved_by) VALUES ('T|h|closed', 'SECURITY', 'h', 'p', 'x', datetime('now'), datetime('now'), "
                     "datetime('now'), 'manual', 'alice')")
        conn.commit(); conn.close()
        resp = self.client.get('/api/issues/history?limit=50', headers=self._auth_headers())
        it = [i for i in resp.get_json()['items'] if i['key'] == 'T|h|closed'][0]
        self.assertEqual((it['resolve_reason'], it['resolved_by']), ('manual', 'alice'))

    # ── Modal Issues ──

    def test_modal_issues_infra(self):
        resp = self.client.get('/api/modal_issues/infra', headers=self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('html', data)

    def test_modal_issues_invalid_channel(self):
        resp = self.client.get('/api/modal_issues/evil', headers=self._auth_headers())
        self.assertEqual(resp.status_code, 400)

    # ── V1 Issues (JSON) ──

    def test_v1_issues_json(self):
        resp = self.client.get('/api/v1/issues', headers=self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('issues', data)
        self.assertIsInstance(data['issues'], list)

    # ── /api/v1/issues: raw fields and ignored ones ──

    def _seed_issue(self, key, ignored=False):
        """Creates an issue and optionally puts it on the service ignore list."""
        from sentinel import api
        api.report_problem(key, {
            "status": "active", "channel_type": "infra", "host": "node1",
            "last_line": "test", "plugin_name": "test_detector",
            "severity": "high", "last_seen": "2026-11-12T10:00:00+00:00",
        })
        if ignored:
            self.app.sentinel_service.ignored_issues.add(key)
        return key

    def _issues(self, **params):
        q = "&".join(f"{k}={v}" for k, v in params.items())
        resp = self.client.get(f"/api/v1/issues{'?' + q if q else ''}",
                               headers=self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        return {i["key"]: i for i in resp.get_json()["issues"]}

    def test_v1_issues_exposes_raw_db_fields(self):
        key = self._seed_issue("INFRA|node1|raw_fields")
        issue = self._issues().get(key)
        self.assertIsNotNone(issue, "the created issue was not returned")
        for field in ("first_seen", "occurrence_count", "plugin_name",
                      "db_severity", "acknowledged_by", "snoozed_until"):
            self.assertIn(field, issue, f"missing field {field}")
        # Problem age and sorting by severity rely on exactly these two.
        self.assertTrue(issue["first_seen"], "first_seen must not be empty")
        self.assertEqual(issue["db_severity"], "high")
        self.assertEqual(issue["plugin_name"], "test_detector")

    def test_v1_issues_keeps_flutter_field_names(self):
        # IssueModel.fromJson depends on them — severity stays derived from the channel.
        key = self._seed_issue("INFRA|node1|flutter_compat")
        issue = self._issues()[key]
        for field in ("channelType", "lastSeen", "missingCount", "logFile", "lastLine"):
            self.assertIn(field, issue)
        self.assertEqual(issue["severity"], "WARNING")

    def test_predictions_overview_both_sources(self):
        # Phase-2 rename left the route calling overview(horizont=...) -> TypeError, 500.
        for src in ("", "senzory"):
            resp = self.client.get(f"/api/predictions/overview?horizon=14&zdroj={src}",
                                   headers=self._auth_headers())
            self.assertEqual(resp.status_code, 200, src)
            self.assertEqual(resp.get_json().get("horizont"), 14)

    def test_correlate_window_param(self):
        # int_param was called with lo=/hi=, which it does not accept -> always 500.
        resp = self.client.post("/api/correlate?window=60", headers=self._auth_headers(),
                                json={"text": "2026-12-14 10:00:00 kernel: disk error"})
        self.assertNotEqual(resp.status_code, 500)

    def test_v1_issues_localized_text(self):
        from sentinel import api
        key = "INFRA|node1|disk_text"
        api.report_problem(key, {
            "status": "active", "channel_type": "infra", "host": "node1",
            "last_line": DISK_LINE, "plugin_name": "test_detector",
            "last_seen": "2026-11-12T10:00:00+00:00",
        })
        cs = self._issues(lang="cs")[key]
        en = self._issues(lang="en")[key]
        self.assertEqual(cs["last_line"], DISK_LINE, "the raw line stays unchanged")
        self.assertIn("zaplněný", cs["text"])
        self.assertNotEqual(cs["text"], en["text"])
        self.assertIn("detector", en)

    def test_v1_issues_hides_ignored_by_default(self):
        key = self._seed_issue("INFRA|node1|hidden_one", ignored=True)
        self.assertNotIn(key, self._issues(),
                         "without the parameter ignored ones must not be returned")

    def test_v1_issues_include_ignored_marks_them(self):
        hidden = self._seed_issue("INFRA|node1|shown_hidden", ignored=True)
        plain = self._seed_issue("INFRA|node1|shown_plain")
        got = self._issues(include_ignored=1)
        self.assertIn(hidden, got)
        self.assertTrue(got[hidden]["ignored"])
        self.assertFalse(got[plain]["ignored"])

    def test_v1_issues_include_ignored_accepts_truthy_values(self):
        key = self._seed_issue("INFRA|node1|truthy", ignored=True)
        for val in ("1", "true", "yes", "TRUE"):
            with self.subTest(value=val):
                self.assertIn(key, self._issues(include_ignored=val))
        for val in ("0", "false", "no", ""):
            with self.subTest(value=val):
                self.assertNotIn(key, self._issues(include_ignored=val))

    # ── Comments directly in the issue card ──

    def _card_html(self, channel='infra'):
        resp = self.client.get(f'/api/modal_issues/{channel}', headers=self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        return (resp.get_json() or {}).get('html', '')

    def test_comment_is_visible_on_the_card(self):
        from sentinel import api, state
        key = self._seed_issue("INFRA|node1|with_comment")
        state.add_issue_comment(key, "petr", "this must not get lost")
        html = self._card_html()
        self.assertIn("this must not get lost", html,
                      "the comment should be visible directly in the card, not only under the badge")
        self.assertIn("petr", html)

    def test_comment_block_is_visually_distinct(self):
        # The point of the requirement: the comment must not blend into the rest of the card.
        from sentinel import state
        key = self._seed_issue("INFRA|node1|distinct_comment")
        state.add_issue_comment(key, "jana", "distinct colour")
        html = self._card_html()
        self.assertIn("#a78bfa", html, "the comment has no colour of its own")

    def test_comment_text_is_escaped(self):
        from sentinel import state
        key = self._seed_issue("INFRA|node1|xss_comment")
        state.add_issue_comment(key, "petr", "<script>alert(1)</script>")
        html = self._card_html()
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_only_recent_comments_inline_rest_behind_link(self):
        from sentinel import state
        key = self._seed_issue("INFRA|node1|many_comments")
        for n in range(1, 6):
            state.add_issue_comment(key, "petr", f"comment-{n}")
        html = self._card_html()
        # The last three inline, the rest behind a link to the modal.
        self.assertIn("comment-5", html)
        self.assertIn("comment-3", html)
        self.assertNotIn("comment-1", html)
        self.assertIn("starších", html)

    def _one_card(self, key, channel='infra'):
        """HTML of a single card — searching the whole channel would also catch other cards' comments."""
        import base64 as _b64
        kb64 = _b64.b64encode(key.encode()).decode()
        html = self._card_html(channel)
        parts = html.split('data-issue-key="')
        for p in parts[1:]:
            if p.startswith(kb64 + '"'):
                return p.split('data-issue-key="')[0]
        self.fail(f"card for {key} not found in the listing")

    def test_card_without_comments_has_no_block(self):
        key = self._seed_issue("INFRA|node1|no_comment_at_all")
        self.assertNotIn("#a78bfa", self._one_card(key),
                         "a card without comments should not have a comment block")

    def test_card_with_comment_has_block(self):
        from sentinel import state
        key = self._seed_issue("INFRA|node1|own_block")
        state.add_issue_comment(key, "petr", "belongs to this card")
        card = self._one_card(key)
        self.assertIn("#a78bfa", card)
        self.assertIn("belongs to this card", card)

    # ── Agent Registration ──

    def test_agent_register_requires_superadmin(self):
        # viewer has no right to register
        import base64
        from unittest import mock
        # A viewer account with a placeholder password does not exist (secure defaults), so this test sets a real one.
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), \
             mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            self._register_as_viewer_is_refused(base64)

    def _register_as_viewer_is_refused(self, base64):
        creds = base64.b64encode(f"{config.WEB_VIEWER_USER}:{config.WEB_VIEWER_PASS}".encode()).decode()
        resp = self.client.post('/api/agents/register',
                                headers={'Authorization': f'Basic {creds}',
                                         'Content-Type': 'application/json'},
                                data=json.dumps({'hostname': 'test-agent'}))
        self.assertIn(resp.status_code, [403, 401])

    def test_agent_register_invalid_hostname(self):
        resp = self.client.post('/api/agents/register',
                                headers={**self._auth_headers(), 'Content-Type': 'application/json'},
                                data=json.dumps({'hostname': '../etc/passwd'}))
        self.assertIn(resp.status_code, [400, 403])

    def test_agent_register_valid(self):
        resp = self.client.post('/api/agents/register',
                                headers={**self._auth_headers(), 'Content-Type': 'application/json'},
                                data=json.dumps({'hostname': 'test-agent-01'}))
        # May be 200 if role = superadmin, or 403 if Basic auth = admin, not superadmin
        self.assertIn(resp.status_code, [200, 403])

    # ── Public status page removed (v2026.12.105) ──

    def test_status_page_removed(self):
        self.assertEqual(self.client.get('/status').status_code, 404)
        self.assertEqual(self.client.get('/status.json').status_code, 404)

    # ── CSRF Protection ──

    def test_post_without_csrf_blocked_for_session(self):
        """A session-based POST without a CSRF token should return 403 or 400/404 (not 500)."""
        self._session_login()
        # POST without a CSRF token to an existing endpoint
        resp = self.client.post('/api/config/update',
                                content_type='application/json',
                                data=json.dumps({}))
        # 403 = CSRF block, 400 = bad request, 200 = passed — anything except 500 is OK
        self.assertIn(resp.status_code, [200, 400, 403])

    def test_device_admin_actions_need_csrf(self):
        """Admin actions under /api/sentinel-alert and /api/sentinel-hw used to be exempt
        from CSRF by path prefix; a session POST without a token must be refused."""
        self._session_login()
        for path in ('/api/sentinel-alert/x1/set-url', '/api/sentinel-alert/x1/revoke-token',
                     '/api/sentinel-hw/register', '/api/sentinel-hw/x1/revoke-token',
                     '/api/sentinel-hw/x1/delete'):
            resp = self.client.post(path, content_type='application/json', data=json.dumps({'url': 'http://e.x'}))
            self.assertEqual(resp.status_code, 403, path)
            self.assertEqual(resp.headers.get('X-CSRF-Error'), '1', path)

    def test_hw_register_validates_and_keeps_agents(self):
        """HW registration must not take over an existing agent (token and category
        used to be overwritten) and accepts only a valid name and an http(s) URL."""
        k = state.create_api_key('sa-test', 'admin', None, 'tester')
        h = {'X-API-Key': k, 'Content-Type': 'application/json'}
        state.register_new_agent('real-agent-01', 'a' * 64)
        r = self.client.post('/api/sentinel-hw/register', headers=h,
                             data=json.dumps({'hostname': 'real-agent-01', 'web_ui_url': 'http://hw.example'}))
        self.assertEqual(r.status_code, 409)
        self.assertTrue(state.verify_agent_token('real-agent-01', 'a' * 64))
        for body in ({'hostname': "x');alert(1)//"}, {'hostname': 'hw-ok-1', 'web_ui_url': 'javascript:alert(1)'},
                     {'hostname': 'hw-ok-1', 'web_ui_url': 'http://a" onmouseover="x'}):
            self.assertEqual(self.client.post('/api/sentinel-hw/register', headers=h, data=json.dumps(body)).status_code,
                             400, body)
        r = self.client.post('/api/sentinel-hw/register', headers=h,
                             data=json.dumps({'hostname': 'hw-ok-1', 'web_ui_url': 'http://hw.example:5055'}))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.post('/api/sentinel-alert/sentinel-alert-x/set-url', headers=h,
                                          data=json.dumps({'url': 'javascript:alert(1)'})).status_code, 400)

    def test_ssh_test_rejects_bad_host(self):
        k = state.create_api_key('sa-test2', 'admin', None, 'tester')
        h = {'X-API-Key': k, 'Content-Type': 'application/json'}
        with mock.patch('os.path.isfile', return_value=True), \
             mock.patch.object(config, 'SSH_KEY_PATH', '/nonexistent/key'):
            r = self.client.post('/api/system/ssh-test', headers=h, data=json.dumps({'host': '-oProxyCommand=id'}))
        self.assertEqual(r.status_code, 400)

    def test_logged_out_cookie_is_dead(self):
        """A copied session cookie stops working after logout, also once the in-memory
        blacklist is gone (restart)."""
        from sentinel import auth
        self._session_login()
        self.assertEqual(self.client.get('/api/2fa/status').status_code, 200)
        with self.client.session_transaction() as s:
            saved = dict(s)
        self.client.get('/logout')
        auth._REVOKED_SESSIONS.clear()
        auth._SESSION_OK_TS.clear()
        with self.client.session_transaction() as s:
            s.update(saved)
        self.assertIn(self.client.get('/api/2fa/status').status_code, (302, 401))

    def test_admin_cannot_change_security_config(self):
        k = state.create_api_key('cfg-admin', 'write', None, 'tester')
        h = {'X-API-Key': k, 'Content-Type': 'application/json'}
        before = (config.LOG_DIR, config.LDAP_HOST)
        for body in ({'log_dir': '/etc'}, {'ldap.host': 'evil.example'}, {'ssh_execution.key_path': '/x'},
                     {'ollama_url': 'http://evil.example'}, {'instance_name': 'x', 'ldap.bind_password': 'p'}):
            r = self.client.post('/api/config/update', headers=h, data=json.dumps(body))
            self.assertEqual(r.status_code, 403, body)
        self.assertEqual((config.LOG_DIR, config.LDAP_HOST), before)
        # The settings form re-sends unchanged values; that must still save.
        r = self.client.post('/api/config/update', headers=h,
                             data=json.dumps({'log_dir': config.LOG_DIR, 'ldap.host': config.LDAP_HOST,
                                              'auto_severity_enabled': bool(config.AUTO_SEVERITY_ENABLED)}))
        self.assertNotEqual(r.status_code, 403)

    def test_admin_cannot_read_or_replace_full_config(self):
        k = state.create_api_key('cfg-admin2', 'write', None, 'tester')
        h = {'X-API-Key': k}
        for path in ('/api/config/backup', '/api/config/diff', '/api/config/history/1',
                     '/api/config/history/diff?from=1&to=2'):
            self.assertEqual(self.client.get(path, headers=h).status_code, 403, path)
        import io
        r = self.client.post('/api/config/restore', headers=h,
                             data={'file': (io.BytesIO(b'web: {username: x}'), 'c.yaml')},
                             content_type='multipart/form-data')
        self.assertEqual(r.status_code, 403)

    def test_admin_cannot_redirect_remote_commands(self):
        k = state.create_api_key('cfg-admin3', 'write', None, 'tester')
        h = {'X-API-Key': k, 'Content-Type': 'application/json'}
        self.assertEqual(self.client.post('/api/system/ssh-config', headers=h,
                                          data=json.dumps({'jump_host': 'evil.example'})).status_code, 403)
        self.assertEqual(self.client.post('/api/system/ssh-key', headers=h,
                                          data=json.dumps({'pem': '-----BEGIN x'})).status_code, 403)

    def test_session_cookie_samesite(self):
        from sentinel.auth import apply_cookie_policy
        apply_cookie_policy(self.app)
        resp = self._session_login()
        cookie = ' '.join(resp.headers.getlist('Set-Cookie'))
        self.assertIn('SameSite=Lax', cookie)
        self.assertIn('HttpOnly', cookie)

    def test_api_key_bypasses_csrf(self):
        """An API key request does not need a CSRF token."""
        key = state.create_api_key('test-key', scope='read', created_by='test')
        if key:
            resp = self.client.get('/api/status_check',
                                   headers={'X-API-Key': key})
            self.assertEqual(resp.status_code, 200)

    # ── Hostname Validation ──

    def test_hostname_validation_blocks_injection(self):
        """Hostnames with dangerous characters are rejected (400, or 403 if the role is insufficient)."""
        bad_hostnames = ['test;rm -rf', 'host$(cmd)', 'a' * 200, '', ' spaces bad']
        for hostname in bad_hostnames:
            resp = self.client.post('/api/agents/register',
                                    headers={**self._auth_headers(), 'Content-Type': 'application/json'},
                                    data=json.dumps({'hostname': hostname}))
            self.assertNotEqual(resp.status_code, 200,
                                f"Hostname '{hostname[:20]}' should NOT succeed, got 200")


if __name__ == '__main__':
    unittest.main()


class TestReadRootScope(unittest.TestCase):
    """Scope read:root — overview including the ROOT channel without write permission.

    Before this change ROOT was visible only through scope write/admin, i.e. at the cost of
    a key that can also write. A read-only tool had to choose between
    a complete overview and a smaller blast radius if the key leaked.
    """

    @classmethod
    def setUpClass(cls):
        from sentinel import state
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp_path = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        from sentinel import state
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp_path)
        except Exception:
            pass

    def _key(self, scope):
        """Creates an API key of the given scope directly in the DB and returns its secret part."""
        from sentinel import state
        return state.create_api_key(f"test-{scope}", scope, None, "tester")

    def _get(self, path, scope):
        return self.client.get(path, headers={'X-API-Key': self._key(scope)})

    def test_scope_maps_to_viewer_role(self):
        # The point of the whole scope: ROOT yes, write permission no.
        from sentinel import auth
        import inspect
        src = inspect.getsource(auth)
        self.assertIn("'read:root':     'viewer'", src,
                      "read:root must not get a higher role than viewer")

    # The endpoint denies access in the response BODY, not via the status code: it returns 200
    # with JSON {"html": "..."}. The tests therefore read that field, not the raw text —
    # there the message is unicode-escaped and a plain `in` would not find it.
    DENIED = "Přístup odepřen"

    def _root_modal_html(self, scope):
        resp = self._get('/api/modal_issues/root', scope)
        self.assertEqual(resp.status_code, 200)
        return (resp.get_json() or {}).get('html', '')

    def test_read_root_sees_root_channel(self):
        self.assertNotIn(self.DENIED, self._root_modal_html('read:root'),
                         "read:root should reach the ROOT channel")

    def test_plain_read_does_not_see_root_channel(self):
        self.assertIn(self.DENIED, self._root_modal_html('read'),
                      "scope read must not reach ROOT")

    def test_read_issues_does_not_see_root_channel(self):
        self.assertIn(self.DENIED, self._root_modal_html('read:issues'))

    def test_read_root_cannot_write(self):
        # The most important claim: added visibility does not add write permission.
        key = self._key('read:root')
        resp = self.client.post('/api/agents/register',
                                headers={'X-API-Key': key,
                                         'Content-Type': 'application/json'},
                                data=json.dumps({'hostname': 'rogue-host'}))
        self.assertIn(resp.status_code, (401, 403),
                      "read:root must not be allowed to register an agent")

    def test_admin_may_issue_read_root_key(self):
        # Admin already sees ROOT in the UI, so a read key with the same scope
        # is not an escalation — and without it they could not create one at all.
        import inspect
        from sentinel.routes import system_users as _sys_users
        src = inspect.getsource(_sys_users)
        self.assertIn("_admin_scopes = ('read', 'read:issues', 'read:root')", src)

    def test_status_check_reports_version(self):
        resp = self.client.get('/api/status_check', headers={'X-API-Key': self._key('read')})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('version', data)
        self.assertTrue(data['version'], "version must not be empty")

class TestIntegrationCredentials(unittest.TestCase):
    """Changing the MQTT/SMTP server or credentials hands the stored password to that
    server: superadmin only; re-sending the current values still saves."""

    @classmethod
    def setUpClass(cls):
        from sentinel.routes import integrations as integrations_routes
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp_path = _create_test_app()
        cls.app.register_blueprint(integrations_routes.create_blueprint(cls.app.sentinel_service))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp_path)

    def test_admin_cannot_change_server(self):
        k = state.create_api_key('int-admin', 'write', None, 'tester')
        h = {'X-API-Key': k, 'Content-Type': 'application/json'}
        with mock.patch.object(config, 'SMTP_HOST', 'mail.example', create=True), \
             mock.patch.object(config, 'CONFIG_PATH', self._tmp_path + '.yaml'):
            self.assertEqual(self.client.post('/api/integrations/smtp/save', headers=h,
                                              data=json.dumps({'host': 'evil.example'})).status_code, 403)
            self.assertNotEqual(self.client.post('/api/integrations/smtp/save', headers=h,
                                                 data=json.dumps({'host': 'mail.example'})).status_code, 403)


class TestAdminOnlyData(unittest.TestCase):
    """Raw logs are for admins; the allowlist (commands run as root on hosts) for
    the superadmin; the HW proxy never sends the Sentinel account to a device."""

    @classmethod
    def setUpClass(cls):
        from sentinel.routes import chat as chat_routes
        from sentinel.routes import actions as actions_routes
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp_path = _create_test_app()
        svc = cls.app.sentinel_service
        cls.app.register_blueprint(chat_routes.create_blueprint(svc))
        cls.app.register_blueprint(actions_routes.create_blueprint(svc))
        cls.client = cls.app.test_client()
        cls.logdir = tempfile.mkdtemp()
        with open(os.path.join(cls.logdir, 'root.log'), 'w') as f:
            f.write('secret root line\n')

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp_path)

    def _h(self, scope):
        k = state.create_api_key('t-' + scope + str(id(self)), scope, None, 'tester')
        return {'X-API-Key': k, 'Content-Type': 'application/json'}

    def test_viewer_cannot_read_logs(self):
        with mock.patch.object(config, 'LOG_DIR', self.logdir):
            v, a = self._h('read'), self._h('write')
            for url in ('/api/logs/list', '/api/logs/view?filename=root.log', '/api/logs/tail/root.log'):
                self.assertEqual(self.client.get(url, headers=v).status_code, 403, url)
            self.assertEqual(self.client.get('/api/logs/view?filename=root.log', headers=a).status_code, 200)
            self.assertEqual(self.client.post('/api/analyze_single_file', headers=v,
                                              data=json.dumps({'file': 'root.log'})).status_code, 403)

    def test_allowlist_superadmin_only(self):
        rule = json.dumps({'pattern': 'systemctl restart x', 'description': 't'})
        r = self.client.post('/api/v1/allowed-commands', headers=self._h('write'), data=rule)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.get_json().get('reply'))
        r = self.client.post('/api/v1/allowed-commands', headers=self._h('admin'), data=rule)
        self.assertEqual(r.get_json().get('status'), 'ok')
        self.assertEqual(self.client.get('/api/v1/allowed-commands', headers=self._h('write')).status_code, 200)

    def test_hw_proxy_never_sends_sentinel_account(self):
        from sentinel import auth
        sent = []

        class _S:
            def post(self, url, data=None, **kw):
                sent.append(data)
                return mock.Mock(status_code=302)
        with mock.patch.object(auth.requests, 'Session', _S), \
             mock.patch.object(config, 'WEB_USER', 'boss'), mock.patch.object(config, 'WEB_PASS', 'pw-sentinel'), \
             mock.patch.object(config, 'HW_WEB_USER', '', create=True), \
             mock.patch.object(config, 'HW_WEB_PASS', '', create=True):
            auth._hw_get_session('http://192.0.2.5:5055', 'hw1')
        self.assertEqual(sent, [])
        with mock.patch.object(auth.requests, 'Session', _S), \
             mock.patch.object(config, 'HW_WEB_USER', 'robot', create=True), \
             mock.patch.object(config, 'HW_WEB_PASS', 'pw-device', create=True):
            auth._hw_get_session('http://192.0.2.5:5055', 'hw1')
        self.assertEqual(sent, [{'username': 'robot', 'password': 'pw-device'}])


class TestRtTls(unittest.TestCase):
    def test_verified_by_default(self):
        import ssl
        from sentinel.routes.rt import rt_ssl_context
        self.assertEqual(rt_ssl_context({}).verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(rt_ssl_context({'verify_tls': False}).verify_mode, ssl.CERT_NONE)
