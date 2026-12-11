"""Endpoint /api/overwatch/ingest: autentizace, validace a zakladani nalezu."""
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


class Zaklad(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.register_blueprint(ow_routes.create_blueprint(None))
        self.client = self.app.test_client()

        self.zalozene = []    # (klic, data)
        self.uzavrene = []    # klic
        self.ulozene_uzly = []

        self.p_token = mock.patch('sentinel.state.verify_agent_token',
                                  side_effect=lambda h, t: t == 'spravny')
        self.p_save = mock.patch('sentinel.state.save_problem',
                                 side_effect=lambda k, d: self.zalozene.append((k, d)))
        self.p_res = mock.patch('sentinel.state.resolve_problem',
                                side_effect=lambda k, **kw: self.uzavrene.append(k))
        self.p_nodes = mock.patch('sentinel.state_overwatch.save_nodes',
                                  side_effect=lambda c, u, reported_by='': (
                                      self.ulozene_uzly.extend(u) or len(u)))
        self.p_keys = mock.patch('sentinel.state_overwatch.active_finding_keys',
                                 return_value=[])
        self.p_issued = mock.patch('sentinel.state.mark_token_issued')
        for p in (self.p_token, self.p_save, self.p_res, self.p_nodes, self.p_keys, self.p_issued):
            p.start()
            self.addCleanup(p.stop)

    def _posli(self, telo, token='spravny', hlavicka=True):
        hlavicky = {'Content-Type': 'application/json'}
        if token and hlavicka:
            hlavicky['X-Overwatch-Token'] = token
        return self.client.post('/api/overwatch/ingest',
                                data=json.dumps(telo), headers=hlavicky)


ZAKLADNI = {'host': 'mgmt1.priklad', 'cluster': 'priklad', 'pas': 'rychly'}


class TestAutentizace(Zaklad):
    def test_bez_tokenu_401(self):
        self.assertEqual(self._posli(ZAKLADNI, token=None).status_code, 401)

    def test_spatny_token_401(self):
        self.assertEqual(self._posli(ZAKLADNI, token='spatny').status_code, 401)

    def test_spravny_token_200(self):
        self.assertEqual(self._posli(ZAKLADNI).status_code, 200)

    def test_token_v_tele_funguje(self):
        """Pro hlasice, ktere hlavicky nastavit neumi."""
        t = dict(ZAKLADNI, token='spravny')
        self.assertEqual(self._posli(t, hlavicka=False).status_code, 200)

    def test_nic_se_neulozi_bez_autentizace(self):
        self._posli(dict(ZAKLADNI, nalezy=[{'klic': 'slurm:uzly:x',
                                            'zavaznost': 'critical',
                                            'zprava': 'x'}]), token='spatny')
        self.assertEqual(self.zalozene, [])
        self.assertEqual(self.ulozene_uzly, [])


class TestValidace(Zaklad):
    def test_neplatny_json(self):
        r = self.client.post('/api/overwatch/ingest', data='neni json',
                             headers={'Content-Type': 'application/json',
                                      'X-Overwatch-Token': 'spravny'})
        self.assertEqual(r.status_code, 400)

    def test_chybi_host(self):
        self.assertEqual(self._posli({'cluster': 'c'}).status_code, 400)

    def test_uzly_musi_byt_seznam(self):
        r = self._posli(dict(ZAKLADNI, uzly={'ne': 'slovnik'}))
        self.assertEqual(r.status_code, 400)

    def test_nalezy_musi_byt_seznam(self):
        r = self._posli(dict(ZAKLADNI, nalezy='text'))
        self.assertEqual(r.status_code, 400)

    def test_uzly_bez_clusteru_se_odmitnou(self):
        """Uzel bez clusteru by se nededupoval spravne."""
        r = self._posli({'host': 'h', 'uzly': [{'uzel': 'cn1'}]})
        self.assertEqual(r.status_code, 400)


class TestNalezy(Zaklad):
    def test_zalozi_issue_se_spravnym_klicem(self):
        self._posli(dict(ZAKLADNI, nalezy=[
            {'klic': 'slurm:uzly:not-responding', 'zavaznost': 'critical',
             'zprava': '17 uzlu'}]))
        self.assertEqual(len(self.zalozene), 1)
        klic, data = self.zalozene[0]
        self.assertEqual(klic, 'OVERWATCH|priklad|slurm:uzly:not-responding')
        self.assertEqual(data['db_severity'], 'critical')
        self.assertEqual(data['plugin_name'], 'overwatch_slurm')
        self.assertEqual(data['last_line'], '17 uzlu')

    def test_neznama_zavaznost_je_warning(self):
        self._posli(dict(ZAKLADNI, nalezy=[{'klic': 'a:b', 'zavaznost': 'vymysl'}]))
        self.assertEqual(self.zalozene[0][1]['db_severity'], 'warning')

    def test_svisla_carka_v_klici_se_nahradi(self):
        """Carka oddeluje casti klice issue, uvnitr byt nesmi."""
        self._posli(dict(ZAKLADNI, nalezy=[{'klic': 'a|b', 'zavaznost': 'info'}]))
        self.assertEqual(self.zalozene[0][0], 'OVERWATCH|priklad|a_b')

    def test_nalez_bez_klice_se_preskoci(self):
        self._posli(dict(ZAKLADNI, nalezy=[{'zprava': 'bez klice'}, {'klic': 'a:b'}]))
        self.assertEqual(len(self.zalozene), 1)

    def test_bez_clusteru_se_pouzije_host(self):
        self._posli({'host': 'mgmt1', 'nalezy': [{'klic': 'a:b'}]})
        self.assertEqual(self.zalozene[0][0], 'OVERWATCH|mgmt1|a:b')

    def test_strop_na_pocet_nalezu(self):
        mnoho = [{'klic': 'a:%d' % i} for i in range(ow_routes.MAX_NALEZU + 50)]
        self._posli(dict(ZAKLADNI, nalezy=mnoho))
        self.assertEqual(len(self.zalozene), ow_routes.MAX_NALEZU)


class TestUzavirani(Zaklad):
    def test_zmizely_nalez_se_uzavre(self):
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=['OVERWATCH|priklad|slurm:uzly:stary']):
            self._posli(dict(ZAKLADNI, oblasti=['slurm:uzly'], nalezy=[]))
        self.assertEqual(self.uzavrene, ['OVERWATCH|priklad|slurm:uzly:stary'])

    def test_stale_hlaseny_nalez_se_NEuzavre(self):
        klic = 'OVERWATCH|priklad|slurm:uzly:not-responding'
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=[klic]):
            self._posli(dict(ZAKLADNI, oblasti=['slurm:uzly'],
                             nalezy=[{'klic': 'slurm:uzly:not-responding'}]))
        self.assertEqual(self.uzavrene, [])

    def test_bez_oblasti_se_nic_neuzavira(self):
        """Hlaseni, ktere nerekne co vyhodnocovalo, nesmi nic zavrit."""
        with mock.patch('sentinel.state_overwatch.active_finding_keys',
                        return_value=['OVERWATCH|priklad|x:y']):
            self._posli(dict(ZAKLADNI, nalezy=[]))
        self.assertEqual(self.uzavrene, [])

    def test_odpoved_hlasi_pocty(self):
        r = self._posli(dict(ZAKLADNI, uzly=[{'uzel': 'cn1'}],
                             nalezy=[{'klic': 'a:b'}]))
        d = r.get_json()
        self.assertEqual(d['status'], 'ok')
        self.assertEqual(d['uzlu'], 1)
        self.assertEqual(d['nalezu'], 1)


class TestCteniVyzadujeAutentizaci(Zaklad):
    def test_summary_bez_prihlaseni(self):
        r = self.client.get('/api/overwatch/summary')
        self.assertNotEqual(r.status_code, 200)

    def test_nodes_bez_prihlaseni(self):
        r = self.client.get('/api/overwatch/nodes')
        self.assertNotEqual(r.status_code, 200)


if __name__ == '__main__':
    unittest.main()


class TestAutoregistrace(Zaklad):
    """Sdileny auto_register_token: novy host dostane vlastni token, existujici s vlastnim ne."""

    def setUp(self):
        super().setUp()
        self.registrovane = []
        self.tabulka = {}
        for p in (mock.patch('sentinel.config.AUTO_REGISTER_TOKEN', '<sdileny>', create=True),
                  mock.patch('sentinel.state.agent_token_row', side_effect=lambda h: self.tabulka.get(h)),
                  mock.patch('sentinel.state.register_new_agent',
                             side_effect=lambda h, t, category=None: (self.registrovane.append((h, category)),
                                                                     self.tabulka.__setitem__(h, (t, 0))))):
            p.start()
            self.addCleanup(p.stop)

    def test_novy_host_dostane_vlastni_token(self):
        r = self._posli(ZAKLADNI, token='<sdileny>')
        self.assertEqual(r.status_code, 200)
        vydany = r.get_json().get('issued_token')
        self.assertTrue(vydany and vydany != '<sdileny>')
        self.assertEqual(self.registrovane, [('mgmt1.priklad', 'overwatch')])

    def test_host_s_vlastnim_tokenem_sdileny_odmitne(self):
        self.tabulka['mgmt1.priklad'] = ('vlastni', 1)
        self.assertEqual(self._posli(ZAKLADNI, token='<sdileny>').status_code, 401)

    def test_neplatne_jmeno_odmitnuto(self):
        self.assertEqual(self._posli(dict(ZAKLADNI, host='../x'), token='<sdileny>').status_code, 401)
