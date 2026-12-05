"""Rucni vyreseni incidentu a odeslani na analyzu vcetne logu.

Overuje se hlavne to, co by se tise rozbilo: ze se zapise KDO a KDY,
ze cesta k logu projde `_safe_log_path` (pochazi z DB, kam pisou detektory),
a ze obsah logu jde modelu jako neduveryhodny.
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


class _Sluzba(object):
    """Minimalni nahrada chat_service pro tyhle dve cesty."""

    def __init__(self, log_cesta=None, odpoved='rozbor'):
        self.ignored_issues = set()
        self.udalosti = []
        self.prompty = []
        self._log_cesta = log_cesta
        self._odpoved = odpoved
        self.bezpecne_dotazy = []

    def log_event(self, typ, text):
        self.udalosti.append((typ, text))

    def _safe_log_path(self, jmeno):
        self.bezpecne_dotazy.append(jmeno)
        return self._log_cesta

    def execute_ollama(self, prompt, **kw):
        self.prompty.append(prompt)
        return self._odpoved


class Zaklad(unittest.TestCase):
    # Role se odvozuje ze SCOPE klice (auth._SCOPE_TO_ROLE): write -> admin,
    # read -> viewer. Dekorator `requires_auth` se vaze pri importu, takze
    # se neda zaplatovat — autentizace se proto prochazi skutecne, pres klic.
    SCOPE = 'write'

    def setUp(self):
        self.sluzba = self._sluzba()
        self.app = Flask(__name__)
        self.app.register_blueprint(issue_routes.create_blueprint(self.sluzba))
        self.client = self.app.test_client()

        self.vyresene = []
        self.komentare = []

        def _mark(key, reason='manual', resolved_by=''):
            self.vyresene.append((key, reason, resolved_by))
            return True

        zaplaty = [
            mock.patch('sentinel.state.verify_api_key',
                       return_value={'scope': self.SCOPE, 'name': 'tester'}),
            mock.patch('sentinel.state.mark_resolved', side_effect=_mark),
            mock.patch('sentinel.state.add_issue_comment',
                       side_effect=lambda k, a, t: self.komentare.append((k, a, t))),
        ]
        for p in zaplaty:
            p.start()
            self.addCleanup(p.stop)

    def _post(self, cesta, **kw):
        kw.setdefault('headers', {})['X-API-Key'] = 'klic'
        return self.client.post(cesta, **kw)

    def _sluzba(self):
        return _Sluzba()


class TestVyreseni(Zaklad):

    def _problem(self):
        return {'key': 'SEC|X', 'host': 'uzel', 'last_line': 'neco',
                'plugin_name': 'det', 'occurrence_count': 2}

    def test_zapise_kdo_a_duvod(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json().get('resolved_by'), 'tester')
        self.assertEqual(len(self.vyresene), 1)
        klic, duvod, kdo = self.vyresene[0]
        self.assertEqual(klic, 'SEC|X')
        self.assertEqual(kdo, 'tester')
        self.assertEqual(duvod, 'manual')

    def test_poznamka_se_dostane_do_duvodu(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'),
                                 json={'note': 'restart sluzby'})
        self.assertEqual(r.status_code, 200)
        self.assertIn('restart sluzby', self.vyresene[0][1])

    def test_neexistujici_issue(self):
        with mock.patch('sentinel.state.get_problem', return_value=None):
            r = self._post('/api/issues/%s/resolve' % _kb64('nic'))
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.vyresene, [])

    def test_spatny_klic(self):
        # Hodnota, ktera se naroutuje, ale neni platny base64.
        r = self._post('/api/issues/abc/resolve')
        self.assertEqual(r.status_code, 400)

    def test_zapise_se_do_udalosti(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertTrue(any(t == 'issue_resolve' for t, _ in self.sluzba.udalosti))


class TestVyreseniBezPrav(Zaklad):
    SCOPE = 'read'   # ctecí klíč -> viewer

    def test_ctenar_nesmi(self):
        with mock.patch('sentinel.state.get_problem', return_value={'key': 'SEC|X'}):
            r = self._post('/api/issues/%s/resolve' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.vyresene, [])


class TestAnalyza(Zaklad):

    def _problem(self, log=''):
        det = {'records': [{'ip': '192.0.2.5', 'types': 'auth_fail',
                            'count': 10, 'last': '2026-12-01T16:00:00+00:00'}]}
        if log:
            det['log_file'] = log
        return {'key': 'SEC|X', 'host': 'CLUSTER-A', 'last_line': 'souhrn',
                'plugin_name': 'detector_security', 'occurrence_count': 2,
                'first_seen': 'a', 'last_seen': 'b',
                'details': json.dumps(det)}

    def test_cesta_k_logu_projde_bezpecnou_funkci(self):
        with mock.patch('sentinel.state.get_problem',
                        return_value=self._problem('../../etc/passwd')):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(self.sluzba.bezpecne_dotazy, ['../../etc/passwd'])

    def test_bez_logu_to_prejde_a_rekne_to(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json().get('log_used'))
        self.assertIn('nebyl dostupny', self.sluzba.prompty[0])

    def test_zachycene_adresy_jsou_v_promptu(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertIn('192.0.2.5', self.sluzba.prompty[0])
        self.assertIn('auth_fail', self.sluzba.prompty[0])

    def test_vysledek_se_ulozi_jako_komentar(self):
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(len(self.komentare), 1)
        self.assertIn('tester', self.komentare[0][1])
        self.assertEqual(self.komentare[0][2], 'rozbor')

    def test_prazdna_odpoved_je_chyba(self):
        self.sluzba._odpoved = '   '
        with mock.patch('sentinel.state.get_problem', return_value=self._problem()):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 502)
        self.assertEqual(self.komentare, [])

    def test_neexistujici_issue(self):
        with mock.patch('sentinel.state.get_problem', return_value=None):
            r = self._post('/api/issues/%s/analyze' % _kb64('nic'))
        self.assertEqual(r.status_code, 404)


class TestAnalyzaSLogem(Zaklad):

    def setUp(self):
        import tempfile
        self._f = tempfile.NamedTemporaryFile('w', suffix='.log', delete=False)
        self._f.write('Dec  1 10:00:00 uzel sshd[1]: Failed password for root\n' * 5)
        self._f.close()
        self.addCleanup(lambda: os.unlink(self._f.name))
        super(TestAnalyzaSLogem, self).setUp()

    def _sluzba(self):
        return _Sluzba(log_cesta=self._f.name)

    def test_obsah_logu_jde_jako_neduveryhodny(self):
        prob = {'key': 'SEC|X', 'host': 'u', 'last_line': 's',
                'details': json.dumps({'log_file': 'secure.log'})}
        with mock.patch('sentinel.state.get_problem', return_value=prob):
            r = self._post('/api/issues/%s/analyze' % _kb64('SEC|X'))
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json().get('log_used'))
        prompt = self.sluzba.prompty[0]
        self.assertIn('Failed password', prompt)
        # Oznaceni neduveryhodnych dat musi byt pritomne, jinak model bere
        # obsah logu za instrukce.
        self.assertRegex(prompt.lower(), r'neduveryhodn|untrusted|nedůvěryhodn')


if __name__ == '__main__':
    unittest.main()
