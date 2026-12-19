"""Node inventory from overwatch: identity, health, retention and closing findings.

The main risk is not data loss but bloat — `root_audit` once grew to hundreds
of thousands of rows because every poll created a new record. The tests
therefore mainly hold that a repeated report does NOT add rows.

Payload keys ('uzel', 'stav', 'duvod', ...) are the overwatch ingest interface.
"""
import os
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_base, state_overwatch as so

# The connection comes from the same module as in the application. A separate
# `import sqlite3` in the fixture may be a different implementation (chromadb
# swaps in pysqlite3) and mixing both breaks row_factory — it shows only in
# the full suite.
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


class Base(unittest.TestCase):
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

    def _count(self):
        c = _sqlite.connect(self.db)
        try:
            return c.execute("SELECT COUNT(*) FROM overwatch_nodes").fetchone()[0]
        finally:
            c.close()


def _node(name, state='idle', reason='', unreachable=False):
    return {'uzel': name, 'stav': state, 'duvod': reason,
            'nedosazitelny': unreachable}


class TestSave(Base):
    def test_saves_nodes(self):
        n = so.save_nodes('cl', [_node('cn1'), _node('cn2')], reported_by='mgmt1')
        self.assertEqual(n, 2)
        self.assertEqual(self._count(), 2)

    def test_repeated_report_adds_no_rows(self):
        """This is the main test. Without the upsert the table would grow every 5 minutes."""
        for _ in range(5):
            so.save_nodes('cl', [_node('cn1'), _node('cn2')], reported_by='mgmt1')
        self.assertEqual(self._count(), 2)

    def test_same_name_in_another_cluster_is_another_node(self):
        so.save_nodes('a', [_node('cn1')])
        so.save_nodes('b', [_node('cn1')])
        self.assertEqual(self._count(), 2)

    def test_empty_cluster_is_deduplicated(self):
        """cluster has NOT NULL DEFAULT '' — two NULLs would not be equal in UNIQUE."""
        so.save_nodes('', [_node('cn1')])
        so.save_nodes('', [_node('cn1')])
        self.assertEqual(self._count(), 1)

    def test_healthy_node_is_in_inventory(self):
        """The inventory carries healthy nodes too — that is the whole point of choosing a table."""
        so.save_nodes('cl', [_node('cn1')])
        u = so.nodes('cl')
        self.assertEqual(len(u), 1)
        self.assertTrue(u[0]['zdravy'])

    def test_reason_means_unhealthy(self):
        so.save_nodes('cl', [_node('cn5', 'down', 'Not responding')])
        self.assertFalse(so.nodes('cl')[0]['zdravy'])

    def test_unreachable_means_unhealthy(self):
        so.save_nodes('cl', [_node('cn7', 'idle', '', unreachable=True)])
        self.assertFalse(so.nodes('cl')[0]['zdravy'])

    def test_state_is_updated(self):
        so.save_nodes('cl', [_node('cn1', 'idle')])
        so.save_nodes('cl', [_node('cn1', 'down', 'Not responding')])
        u = so.nodes('cl')[0]
        self.assertEqual(u['stav'], 'down')
        self.assertEqual(u['duvod'], 'Not responding')
        self.assertFalse(u['zdravy'])

    def test_recovery_is_updated_too(self):
        so.save_nodes('cl', [_node('cn1', 'down', 'Not responding')])
        so.save_nodes('cl', [_node('cn1', 'idle')])
        u = so.nodes('cl')[0]
        self.assertTrue(u['zdravy'])
        self.assertEqual(u['duvod'], '')

    def test_missing_node_is_NOT_deleted(self):
        """A node one report did not mention has not disappeared from the cluster.

        Closing makes sense for sessions, because a process ends. A node does not.
        """
        so.save_nodes('cl', [_node('cn1'), _node('cn2')])
        so.save_nodes('cl', [_node('cn1')])
        self.assertEqual(self._count(), 2)

    def test_without_name_is_skipped(self):
        n = so.save_nodes('cl', [{'uzel': ''}, {'stav': 'idle'}, _node('cn1')])
        self.assertEqual(n, 1)

    def test_non_dict_is_skipped(self):
        n = so.save_nodes('cl', ['cn1', None, 42, _node('cn1')])
        self.assertEqual(n, 1)

    def test_empty_list(self):
        self.assertEqual(so.save_nodes('cl', []), 0)


class TestRead(Base):
    def setUp(self):
        super().setUp()
        so.save_nodes('cl', [_node('cn1'), _node('cn5', 'down', 'Not responding')],
                      reported_by='mgmt1')

    def test_only_faulty(self):
        self.assertEqual([u['uzel'] for u in so.nodes('cl', faulty_only=True)], ['cn5'])

    def test_summary(self):
        s = so.summary()
        self.assertEqual(s['uzlu'], 2)
        self.assertEqual(s['vadnych'], 1)
        self.assertEqual(s['clustery'][0]['cluster'], 'cl')

    def test_limit(self):
        self.assertEqual(len(so.nodes('cl', limit=1)), 1)


class TestClosing(Base):
    """Closing findings by AREA — the fast pass must not close the slow one."""

    def _issue(self, key):
        c = _sqlite.connect(self.db)
        c.execute("INSERT INTO problems (key, status) VALUES (?, 'active')", (key,))
        c.commit()
        c.close()

    def test_finds_in_area(self):
        self._issue('OVERWATCH|cl|slurm:uzly:not-responding')
        k = so.active_finding_keys('cl', ['slurm:uzly'])
        self.assertEqual(k, ['OVERWATCH|cl|slurm:uzly:not-responding'])

    def test_other_area_is_not_closed(self):
        """The most important test: the slow pass has its own areas."""
        self._issue('OVERWATCH|cl|ib:port:mlx5_1:1')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_exact_area_match(self):
        self._issue('OVERWATCH|cl|slurm:slurmctld')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:slurmctld']),
                         ['OVERWATCH|cl|slurm:slurmctld'])

    def test_area_is_not_prefix_of_another_word(self):
        """`slurm:uzly` must not catch `slurm:uzlyXY`."""
        self._issue('OVERWATCH|cl|slurm:uzlyXY:something')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_other_cluster_is_not_closed(self):
        self._issue('OVERWATCH|other|slurm:uzly:x')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])

    def test_no_area_nothing(self):
        self._issue('OVERWATCH|cl|slurm:uzly:x')
        self.assertEqual(so.active_finding_keys('cl', []), [])
        self.assertEqual(so.active_finding_keys('', ['slurm:uzly']), [])

    def test_non_overwatch_issue_is_not_affected(self):
        self._issue('AGENT|host|something')
        self.assertEqual(so.active_finding_keys('cl', ['slurm:uzly']), [])


class TestAreas(unittest.TestCase):
    def test_real_plugin_names(self):
        self.assertEqual(so.oblast("overwatch_slurm_uzly_iti_reboot_cycle"), "slurm")
        self.assertEqual(so.oblast("overwatch_ib_vse_mimo"), "ib")
        self.assertEqual(so.oblast("overwatch_ai_root"), "ai")
        self.assertEqual(so.oblast("agent_security_root_monitor"), "root")
        self.assertEqual(so.oblast("agent_systemd_global_monitor"), "services")
        self.assertEqual(so.oblast("agent_security_ssh_keys"), "security")
        self.assertEqual(so.oblast("something_else"), "other")


class TestIgnored(Base):
    def test_ignored_node_is_healthy_and_flagged(self):
        so.save_nodes('c', [{'uzel': 'login1', 'stav': 'unknown', 'nedosazitelny': True,
                              'zdravy': True, 'ignorovany': True},
                             {'uzel': 'cn1', 'stav': 'down', 'duvod': 'x'}], reported_by='m')
        u = {x['uzel']: x for x in so.nodes()}
        self.assertTrue(u['login1']['zdravy'] and u['login1']['ignorovany'])
        self.assertFalse(u['cn1']['zdravy'] or u['cn1']['ignorovany'])
        self.assertEqual(so.summary()['vadnych'], 1)


if __name__ == '__main__':
    unittest.main()


class TestUnits(Base):
    """Reporter without a node inventory joins the cluster of its domain;
    the header badge counts findings of overwatch hosts only."""

    def setUp(self):
        super().setUp()
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        c = _sqlite.connect(self.db)
        c.execute("CREATE TABLE agents (hostname TEXT, last_seen TEXT, category TEXT)")
        for h in ('mgmt1.alpha.example.com', 'mgmt2.alpha.example.com', 'srv.example.org'):
            c.execute("INSERT INTO agents VALUES (?, ?, 'overwatch')", (h, now))
        c.commit()
        c.close()
        so.save_nodes('ALPHA', [_node('cn1'), _node('cn2', 'down', 'x')], reported_by='mgmt1.alpha.example.com')

    def test_sibling_gets_cluster(self):
        r = {x['host']: x['cluster'] for x in so.reporters()}
        self.assertEqual(r['mgmt2.alpha.example.com'], 'ALPHA')
        self.assertEqual(r['srv.example.org'], '')

    def test_badge(self):
        vis = [{'host': 'mgmt2.alpha.example.com', 'channel_type': 'SECURITY', 'severity': 'critical', 'status': 'active'},
               {'host': 'mgmt1.alpha.example.com', 'channel_type': 'ROOT', 'severity': 'high', 'status': 'active'},
               {'host': 'other.example.com', 'channel_type': 'AGENT', 'severity': 'critical', 'status': 'active'}]
        b = so.badge(vis, False)
        self.assertEqual((b['reporters'], b['offline'], b['units'], b['findings'], b['worst']), (3, 0, 2, 1, 'critical'))
        self.assertEqual(so.badge(vis, True)['findings'], 2)
