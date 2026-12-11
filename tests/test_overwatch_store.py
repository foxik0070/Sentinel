"""Inventar uzlu od overwatch: identita, zdravi, retence a uzavirani nalezu.

Hlavni riziko neni ztrata dat, ale jejich nafouknuti — `root_audit` kdysi
narostl na stovky tisic radku tim, ze kazdy poll zakladal novy zaznam.
Testy proto drzi hlavne to, ze opakovane hlaseni NEpridava radky.
"""
import os
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_base, state_overwatch as so

# Spojeni se bere ze stejneho modulu jako v aplikaci. Vlastni `import sqlite3`
# ve fixture muze byt jina implementace (chromadb podstrkuje pysqlite3) a
# michani obou rozbije row_factory — projevi se az v plne sade (bod 42g).
_sqlite = state_base.sqlite3

SCHEMA = '''CREATE TABLE overwatch_nodes
            (id INTEGER PRIMARY KEY AUTOINCREMENT,
             cluster TEXT NOT NULL DEFAULT '',
             node TEXT NOT NULL DEFAULT '',
             state TEXT DEFAULT '', reason TEXT DEFAULT '',
             unreachable INTEGER DEFAULT 0, healthy INTEGER DEFAULT 1,
             reported_by TEXT DEFAULT '',
             first_seen TEXT, last_seen TEXT,
             ignored INTEGER DEFAULT 0)'''


class Zaklad(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        conn = _sqlite.connect(self.db)
        conn.execute(SCHEMA)
        conn.execute('CREATE UNIQUE INDEX idx_ow_ident ON overwatch_nodes(cluster, node)')
        conn.execute('''CREATE TABLE problems
                        (key TEXT PRIMARY KEY, status TEXT, first_seen TEXT)''')
        conn.commit()
        conn.close()
        self._orig = so._get_conn
        so._get_conn = lambda: _sqlite.connect(self.db)

    def tearDown(self):
        so._get_conn = self._orig
        try:
            os.unlink(self.db)
        except OSError:
            pass

    def _pocet(self):
        c = _sqlite.connect(self.db)
        try:
            return c.execute("SELECT COUNT(*) FROM overwatch_nodes").fetchone()[0]
        finally:
            c.close()


def _uzel(jmeno, stav='idle', duvod='', nedosazitelny=False):
    return {'uzel': jmeno, 'stav': stav, 'duvod': duvod,
            'nedosazitelny': nedosazitelny}


class TestUlozeni(Zaklad):
    def test_ulozi_uzly(self):
        n = so.save_nodes('cl', [_uzel('cn1'), _uzel('cn2')], reported_by='mgmt1')
        self.assertEqual(n, 2)
        self.assertEqual(self._pocet(), 2)

    def test_opakovane_hlaseni_nepridava_radky(self):
        """Tohle je ten hlavni test. Bez upsertu by tabulka rostla kazde 5 minut."""
        for _ in range(5):
            so.save_nodes('cl', [_uzel('cn1'), _uzel('cn2')], reported_by='mgmt1')
        self.assertEqual(self._pocet(), 2)

    def test_stejne_jmeno_v_jinem_clusteru_je_jiny_uzel(self):
        so.save_nodes('a', [_uzel('cn1')])
        so.save_nodes('b', [_uzel('cn1')])
        self.assertEqual(self._pocet(), 2)

    def test_prazdny_cluster_se_dedupuje(self):
        """cluster ma NOT NULL DEFAULT '' — dva NULL by se v UNIQUE nerovnaly."""
        so.save_nodes('', [_uzel('cn1')])
        so.save_nodes('', [_uzel('cn1')])
        self.assertEqual(self._pocet(), 1)

    def test_zdravy_uzel_je_v_inventari(self):
        """Inventar nese i zdrave uzly — to je cely dusledek volby tabulky."""
        so.save_nodes('cl', [_uzel('cn1')])
        u = so.nodes('cl')
        self.assertEqual(len(u), 1)
        self.assertTrue(u[0]['zdravy'])

    def test_duvod_znamena_nezdravy(self):
        so.save_nodes('cl', [_uzel('cn5', 'down', 'Not responding')])
        self.assertFalse(so.nodes('cl')[0]['zdravy'])

    def test_nedosazitelny_znamena_nezdravy(self):
        so.save_nodes('cl', [_uzel('cn7', 'idle', '', nedosazitelny=True)])
        self.assertFalse(so.nodes('cl')[0]['zdravy'])

    def test_stav_se_aktualizuje(self):
        so.save_nodes('cl', [_uzel('cn1', 'idle')])
        so.save_nodes('cl', [_uzel('cn1', 'down', 'Not responding')])
        u = so.nodes('cl')[0]
        self.assertEqual(u['stav'], 'down')
        self.assertEqual(u['duvod'], 'Not responding')
        self.assertFalse(u['zdravy'])

    def test_uzdraveni_se_taky_aktualizuje(self):
        so.save_nodes('cl', [_uzel('cn1', 'down', 'Not responding')])
        so.save_nodes('cl', [_uzel('cn1', 'idle')])
        u = so.nodes('cl')[0]
        self.assertTrue(u['zdravy'])
        self.assertEqual(u['duvod'], '')

    def test_chybejici_uzel_se_NEmaze(self):
        """Uzel, o kterem jedno hlaseni nemluvilo, z clusteru nezmizel.

        U sezeni ma uzavirani smysl, protoze proces skonci. Uzel ne.
        """
        so.save_nodes('cl', [_uzel('cn1'), _uzel('cn2')])
        so.save_nodes('cl', [_uzel('cn1')])
        self.assertEqual(self._pocet(), 2)

    def test_bez_jmena_se_preskoci(self):
        n = so.save_nodes('cl', [{'uzel': ''}, {'stav': 'idle'}, _uzel('cn1')])
        self.assertEqual(n, 1)

    def test_neslovnik_se_preskoci(self):
        n = so.save_nodes('cl', ['cn1', None, 42, _uzel('cn1')])
        self.assertEqual(n, 1)

    def test_prazdny_seznam(self):
        self.assertEqual(so.save_nodes('cl', []), 0)


class TestCteni(Zaklad):
    def setUp(self):
        super().setUp()
        so.save_nodes('cl', [_uzel('cn1'), _uzel('cn5', 'down', 'Not responding')],
                      reported_by='mgmt1')

    def test_jen_vadne(self):
        self.assertEqual([u['uzel'] for u in so.nodes('cl', jen_vadne=True)], ['cn5'])

    def test_souhrn(self):
        s = so.summary()
        self.assertEqual(s['uzlu'], 2)
        self.assertEqual(s['vadnych'], 1)
        self.assertEqual(s['clustery'][0]['cluster'], 'cl')

    def test_limit(self):
        self.assertEqual(len(so.nodes('cl', limit=1)), 1)


class TestUzavirani(Zaklad):
    """Uzavirani nalezu podle OBLASTI — rychly pas nesmi zavirat pomaly."""

    def _issue(self, klic):
        c = _sqlite.connect(self.db)
        c.execute("INSERT INTO problems (key, status) VALUES (?, 'active')", (klic,))
        c.commit()
        c.close()

    def test_najde_v_oblasti(self):
        self._issue('OVERWATCH|cl|slurm:uzly:not-responding')
        k = so.active_finding_keys('cl', ['slurm:uzly'])
        self.assertEqual(k, ['OVERWATCH|cl|slurm:uzly:not-responding'])

    def test_jina_oblast_se_nezavira(self):
        """Nejdulezitejsi test: pomaly pas ma vlastni oblasti."""
        self._issue('OVERWATCH|cl|ib:port:mlx5_1:1')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_presna_shoda_oblasti(self):
        self._issue('OVERWATCH|cl|slurm:slurmctld')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:slurmctld']),
                         ['OVERWATCH|cl|slurm:slurmctld'])

    def test_oblast_neni_prefix_jineho_slova(self):
        """`slurm:uzly` nesmi chytit `slurm:uzlyXY`."""
        self._issue('OVERWATCH|cl|slurm:uzlyXY:neco')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_jiny_cluster_se_nezavira(self):
        self._issue('OVERWATCH|jiny|slurm:uzly:x')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_bez_oblasti_nic(self):
        self._issue('OVERWATCH|cl|slurm:uzly:x')
        self.assertEqual(so.active_finding_keys('cl', []), [])
        self.assertEqual(so.active_finding_keys('', ['slurm:uzly']), [])

    def test_nealertni_issue_se_netyka(self):
        self._issue('AGENT|host|neco')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])


class TestOblasti(unittest.TestCase):
    def test_skutecna_jmena_pluginu(self):
        self.assertEqual(so.oblast("overwatch_slurm_uzly_iti_reboot_cycle"), "slurm")
        self.assertEqual(so.oblast("overwatch_ib_vse_mimo"), "ib")
        self.assertEqual(so.oblast("overwatch_ai_root"), "ai")
        self.assertEqual(so.oblast("agent_security_root_monitor"), "root")
        self.assertEqual(so.oblast("agent_systemd_global_monitor"), "services")
        self.assertEqual(so.oblast("agent_security_ssh_keys"), "security")
        self.assertEqual(so.oblast("neco_jineho"), "other")


class TestIgnorovane(Zaklad):
    def test_ignorovany_uzel_je_zdravy_a_oznaceny(self):
        so.save_nodes('c', [{'uzel': 'login1', 'stav': 'unknown', 'nedosazitelny': True,
                              'zdravy': True, 'ignorovany': True},
                             {'uzel': 'cn1', 'stav': 'down', 'duvod': 'x'}], reported_by='m')
        u = {x['uzel']: x for x in so.nodes()}
        self.assertTrue(u['login1']['zdravy'] and u['login1']['ignorovany'])
        self.assertFalse(u['cn1']['zdravy'] or u['cn1']['ignorovany'])
        self.assertEqual(so.summary()['vadnych'], 1)


if __name__ == '__main__':
    unittest.main()


class TestCelky(Zaklad):
    """Reporter without a node inventory joins the cluster of its domain;
    the header badge counts findings of overwatch hosts only."""

    def setUp(self):
        super().setUp()
        from datetime import datetime, timezone
        ted = datetime.now(timezone.utc).isoformat()
        c = _sqlite.connect(self.db)
        c.execute("CREATE TABLE agents (hostname TEXT, last_seen TEXT, category TEXT)")
        for h in ('mgmt1.alpha.example.com', 'mgmt2.alpha.example.com', 'srv.example.org'):
            c.execute("INSERT INTO agents VALUES (?, ?, 'overwatch')", (h, ted))
        c.commit()
        c.close()
        so.save_nodes('ALPHA', [_uzel('cn1'), _uzel('cn2', 'down', 'x')], reported_by='mgmt1.alpha.example.com')

    def test_sourozenec_dostane_cluster(self):
        r = {x['host']: x['cluster'] for x in so.reporters()}
        self.assertEqual(r['mgmt2.alpha.example.com'], 'ALPHA')
        self.assertEqual(r['srv.example.org'], '')

    def test_odznak(self):
        vis = [{'host': 'mgmt2.alpha.example.com', 'channel_type': 'SECURITY', 'severity': 'critical', 'status': 'active'},
               {'host': 'mgmt1.alpha.example.com', 'channel_type': 'ROOT', 'severity': 'high', 'status': 'active'},
               {'host': 'other.example.com', 'channel_type': 'AGENT', 'severity': 'critical', 'status': 'active'}]
        b = so.badge(vis, False)
        self.assertEqual((b['reporters'], b['offline'], b['units'], b['findings'], b['worst']), (3, 0, 2, 1, 'critical'))
        self.assertEqual(so.badge(vis, True)['findings'], 2)
