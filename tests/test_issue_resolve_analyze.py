"""Manually resolving an incident and sending it for analysis including the log.

Mainly verifies what would break silently: that WHO and WHEN are recorded,
that the log path goes through `_safe_log_path` (it comes from the DB, where detectors write),
and that the log content goes to the model as untrusted.
"""
import json
import os
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import base64

from flask import Flask

from sentinel.routes import issues as issue_routes


def _kb64(k):
    return base64.b64encode(k.encode()).decode()


class _Service(object):
    """Minimal stand-in for chat_service for these two paths."""

    def __init__(self, log_path=None, reply='analysis'):
        self.ignored_issues = set()
        self.events = []
        self.prompts = []
        self._log_path = log_path
        self._reply = reply
        self.safe_path_calls = []

    def log_event(self, kind, text):
        self.events.append((kind, text))

    def _safe_log_path(self, name):
        self.safe_path_calls.append(name)
        return self._log_path

    def execute_ollama(self, prompt, **kw):
        self.prompts.append(prompt)
        return self._reply


class Base(unittest.TestCase):
    # The role is derived from the key SCOPE (auth._SCOPE_TO_ROLE): write -> admin,
    # read -> viewer. The `requires_auth` decorator is bound at import, so it
    # cannot be patched — authentication therefore really runs, via the key.
    SCOPE = 'write'

    def setUp(self):
        self.service = self._make_service()
        self.app = Flask(__name__)
        self.app.register_blueprint(issue_routes.create_blueprint(self.service))
        self.client = self.app.test_client()

        self.resolved = []
        self.comments = []

        def _mark(key, reason='manual', resolved_by=''):
            self.resolved.append((key, reason, resolved_by))
            return True

        patches = [
            mock.patch('sentinel.state.verify_api_key',
                       return_value={'scope': self.SCOPE, 'name': 'tester'}),
            mock.patch('sentinel.state.mark_resolved', side_effect=_mark),
            mock.patch('sentinel.state.add_issue_comment',
                       side_effect=lambda k, a, t: self.comments.append((k, a, t))),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _post(self, path, **kw):
        kw.setdefault('headers', {})['X-API-Key'] = 'key'
        return self.client.post(path, **kw)

    def _make_service(self):
        return _Service()


class TestResolve(Base):

    def _problem(self):
        return {'key': 'SEC|X', 'host': 'node', 'last_line': 'something',
                'plugin_name': 'det', 'occurrence_count': 2}

    def test_records_who_and_reason(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json().get('resolved_by'), 'tester')
        self.assertEqual(len(self.resolved), 1)
        key, reason, who = self.resolved[0]
        self.assertEqual(key, 'SEC|X')
        self.assertEqual(who, 'tester')
        self.assertEqual(reason, 'manual')

    def test_note_gets_into_reason(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'),
                                 json={'note': 'service restart'})
        self.assertEqual(r.status_code, 200)
        self.assertIn('service restart', self.resolved[0][1])

    def test_nonexistent_issue(self):
        with mock.patch('sentinel.state.get_problem', return_value=None):
            r = self._post('/api/issues/%s/resolve' % _kb64('none'))
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.resolved, [])

    def test_bad_key(self):
        # A value that gets routed but is not valid base64.
        r = self._post('/api/issues/abc/resolve')
        self.assertEqual(r.status_code, 400)

    def test_recorded_as_event(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertTrue(any(t == 'issue_resolve' for t, _ in self.service.events))


class TestResolveWithoutRights(Base):
    SCOPE = 'read'   # read key -> viewer

    def test_reader_forbidden(self):
        with mock.patch('sentinel.state.get_problem', return_value={'key': 'SEC|X'}):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.resolved, [])


class TestAnalysis(Base):

    def _problem(self, log=''):
        det = {'records': [{'ip': '192.0.2.5', 'types': 'auth_fail',
                            'count': 10, 'last': '2026-12-01T16:00:00+00:00'}]}
        if log:
            det['log_file'] = log
        return {'key': 'SEC|X', 'host': 'CLUSTER-A', 'last_line': 'summary',
                'plugin_name': 'detector_security', 'occurrence_count': 2,
                'first_seen': 'a', 'last_seen': 'b',
                'details': json.dumps(det)}

    def test_log_path_goes_through_safe_function(self):
        with mock.patch('sentinel.state.get_problem',
                        return_value=self._problem('../../etc/passwd')):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(self.service.safe_path_calls, ['../../etc/passwd'])

    def test_without_log_passes_and_says_so(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json().get('log_used'))
        self.assertIn('nebyl dostupny', self.service.prompts[0])

    def test_captured_addresses_are_in_prompt(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertIn('192.0.2.5', self.service.prompts[0])
        self.assertIn('auth_fail', self.service.prompts[0])

    def test_result_saved_as_comment(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(len(self.comments), 1)
        self.assertIn('tester', self.comments[0][1])
        self.assertEqual(self.comments[0][2], 'analysis')

    def test_empty_response_is_error(self):
        self.service._reply = '   '
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 502)
        self.assertEqual(self.comments, [])

    def test_nonexistent_issue(self):
        with mock.patch('sentinel.state.get_problem', return_value=None):
            r = self._post('/api/issues/%s/analyze' % _kb64('none'))
        self.assertEqual(r.status_code, 404)


class TestAnalysisWithLog(Base):

    def setUp(self):
        import tempfile
        self._f = tempfile.NamedTemporaryFile('w', suffix='.log', delete=False)
        self._f.write('Dec  1 10:00:00 node sshd[1]: Failed password for root\n' * 5)
        self._f.close()
        self.addCleanup(lambda: os.unlink(self._f.name))
        super(TestAnalysisWithLog, self).setUp()

    def _make_service(self):
        return _Service(log_path=self._f.name)

    def test_log_content_goes_as_untrusted(self):
        prob = {'key': 'SEC|X', 'host': 'u', 'last_line': 's',
                'details': json.dumps({'log_file': 'secure.log'})}
        with mock.patch('sentinel.state.get_problem', return_value=prob):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json().get('log_used'))
        prompt = self.service.prompts[0]
        self.assertIn('Failed password', prompt)
        # The untrusted-data marking must be present, otherwise the model takes
        # the log content as instructions.
        self.assertRegex(prompt.lower(), r'neduveryhodn|untrusted|nedůvěryhodn')


if __name__ == '__main__':
    unittest.main()
