"""Endpoint /api/overwatch/ingest: authentication, validation and creating findings."""
import json
import os
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import Flask

from sentinel.routes import overwatch as ow_routes


class Base(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.register_blueprint(ow_routes.create_blueprint(None))
        self.client = self.app.test_client()

        self.created = []    # (key, data)
        self.closed = []    # key
        self.saved_nodes = []

        self.p_token = mock.patch('sentinel.state.verify_agent_token',
                                  side_effect=lambda h, t: t == 'valid')
        self.p_save = mock.patch('sentinel.state.save_problem',
                                 side_effect=lambda k, d: self.created.append((k, d)))
        self.p_res = mock.patch('sentinel.state.resolve_problem',
                                side_effect=lambda k, **kw: self.closed.append(k))
        self.p_nodes = mock.patch('sentinel.state_overwatch.save_nodes',
                                  side_effect=lambda c, u, reported_by='': (
                                      self.saved_nodes.extend(u) or len(u)))
        self.p_keys = mock.patch('sentinel.state_overwatch.active_finding_keys',
                                 return_value=[])
        self.p_issued = mock.patch('sentinel.state.mark_token_issued')
        for p in (self.p_token, self.p_save, self.p_res, self.p_nodes, self.p_keys, self.p_issued):
            p.start()
            self.addCleanup(p.stop)

    def _send(self, body, token='valid', header=True):
        headers = {'Content-Type': 'application/json'}
        if token and header:
            headers['X-Overwatch-Token'] = token
        return self.client.post('/api/overwatch/ingest',
                                data=json.dumps(body), headers=headers)


BASIC = {'host': 'mgmt1.example', 'cluster': 'example', 'pas': 'fast'}


class TestAuthentication(Base):
    def test_no_token_401(self):
        self.assertEqual(self._send(BASIC, token=None).status_code, 401)

    def test_wrong_token_401(self):
        self.assertEqual(self._send(BASIC, token='invalid').status_code, 401)

    def test_valid_token_200(self):
        self.assertEqual(self._send(BASIC).status_code, 200)

    def test_token_in_body_works(self):
        """For reporters that cannot set headers."""
        t = dict(BASIC, token='valid')
        self.assertEqual(self._send(t, header=False).status_code, 200)

    def test_nothing_saved_without_authentication(self):
        self._send(dict(BASIC, nalezy=[{'klic': 'slurm:uzly:x',
                                            'zavaznost': 'critical',
                                            'zprava': 'x'}]), token='invalid')
        self.assertEqual(self.created, [])
        self.assertEqual(self.saved_nodes, [])


class TestValidation(Base):
    def test_invalid_json(self):
        r = self.client.post('/api/overwatch/ingest', data='not json',
                             headers={'Content-Type': 'application/json',
                                      'X-Overwatch-Token': 'valid'})
        self.assertEqual(r.status_code, 400)

    def test_missing_host(self):
        self.assertEqual(self._send({'cluster': 'c'}).status_code, 400)

    def test_nodes_must_be_list(self):
        r = self._send(dict(BASIC, uzly={'not': 'a list'}))
        self.assertEqual(r.status_code, 400)

    def test_findings_must_be_list(self):
        r = self._send(dict(BASIC, nalezy='text'))
        self.assertEqual(r.status_code, 400)

    def test_nodes_without_cluster_rejected(self):
        """A node without a cluster would not be deduplicated correctly."""
        r = self._send({'host': 'h', 'uzly': [{'uzel': 'cn1'}]})
        self.assertEqual(r.status_code, 400)


class TestFindings(Base):
    def test_creates_issue_with_correct_key(self):
        self._send(dict(BASIC, nalezy=[
            {'klic': 'slurm:uzly:not-responding', 'zavaznost': 'critical',
             'zprava': '17 nodes'}]))
        self.assertEqual(len(self.created), 1)
        key, data = self.created[0]
        self.assertEqual(key, 'OVERWATCH|example|slurm:uzly:not-responding')
        self.assertEqual(data['db_severity'], 'critical')
        self.assertEqual(data['plugin_name'], 'overwatch_slurm')
        self.assertEqual(data['last_line'], '17 nodes')

    def test_unknown_severity_is_warning(self):
        self._send(dict(BASIC, nalezy=[{'klic': 'a:b', 'zavaznost': 'made_up'}]))
        self.assertEqual(self.created[0][1]['db_severity'], 'warning')

    def test_pipe_in_key_is_replaced(self):
        """The pipe separates the parts of an issue key; it must not appear inside."""
        self._send(dict(BASIC, nalezy=[{'klic': 'a|b', 'zavaznost': 'info'}]))
        self.assertEqual(self.created[0][0], 'OVERWATCH|example|a_b')

    def test_finding_without_key_skipped(self):
        self._send(dict(BASIC, nalezy=[{'zprava': 'no key'}, {'klic': 'a:b'}]))
        self.assertEqual(len(self.created), 1)

    def test_without_cluster_host_is_used(self):
        self._send({'host': 'mgmt1', 'nalezy': [{'klic': 'a:b'}]})
        self.assertEqual(self.created[0][0], 'OVERWATCH|mgmt1|a:b')

    def test_cap_on_number_of_findings(self):
        many = [{'klic': 'a:%d' % i} for i in range(ow_routes.MAX_FINDINGS + 50)]
        self._send(dict(BASIC, nalezy=many))
        self.assertEqual(len(self.created), ow_routes.MAX_FINDINGS)


class TestClosing(Base):
    def test_vanished_finding_is_closed(self):
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=['OVERWATCH|example|slurm:uzly:old']):
            self._send(dict(BASIC, oblasti=['slurm:uzly'], nalezy=[]))
        self.assertEqual(self.closed, ['OVERWATCH|example|slurm:uzly:old'])

    def test_still_reported_finding_is_NOT_closed(self):
        key = 'OVERWATCH|example|slurm:uzly:not-responding'
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=[key]):
            self._send(dict(BASIC, oblasti=['slurm:uzly'],
                             nalezy=[{'klic': 'slurm:uzly:not-responding'}]))
        self.assertEqual(self.closed, [])

    def test_without_areas_nothing_closes(self):
        """A report that does not say what it evaluated must not close anything."""
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=['OVERWATCH|example|x:y']):
            self._send(dict(BASIC, nalezy=[]))
        self.assertEqual(self.closed, [])

    def test_response_reports_counts(self):
        r = self._send(dict(BASIC, uzly=[{'uzel': 'cn1'}],
                             nalezy=[{'klic': 'a:b'}]))
        d = r.get_json()
        self.assertEqual(d['status'], 'ok')
        self.assertEqual(d['uzlu'], 1)
        self.assertEqual(d['nalezu'], 1)


class TestReadRequiresAuthentication(Base):
    def test_summary_without_login(self):
        r = self.client.get('/api/overwatch/summary')
        self.assertNotEqual(r.status_code, 200)

    def test_nodes_without_login(self):
        r = self.client.get('/api/overwatch/nodes')
        self.assertNotEqual(r.status_code, 200)


if __name__ == '__main__':
    unittest.main()


class TestAutoRegistration(Base):
    """Shared auto_register_token: a new host gets its own token, an existing one with its own token does not."""

    def setUp(self):
        super().setUp()
        self.registered = []
        self.table = {}
        for p in (mock.patch('sentinel.config.AUTO_REGISTER_TOKEN', '<shared>', create=True),
                  mock.patch('sentinel.state.agent_token_row', side_effect=lambda h: self.table.get(h)),
                  mock.patch('sentinel.state.register_new_agent',
                             side_effect=lambda h, t, category=None: (self.registered.append((h, category)),
                                                                     self.table.__setitem__(h, (t, 0))))):
            p.start()
            self.addCleanup(p.stop)

    def test_new_host_gets_own_token(self):
        r = self._send(BASIC, token='<shared>')
        self.assertEqual(r.status_code, 200)
        issued = r.get_json().get('issued_token')
        self.assertTrue(issued and issued != '<shared>')
        self.assertEqual(self.registered, [('mgmt1.example', 'overwatch')])

    def test_host_with_own_token_rejects_shared(self):
        self.table['mgmt1.example'] = ('own', 1)
        self.assertEqual(self._send(BASIC, token='<shared>').status_code, 401)

    def test_invalid_name_rejected(self):
        self.assertEqual(self._send(dict(BASIC, host='../x'), token='<shared>').status_code, 401)
