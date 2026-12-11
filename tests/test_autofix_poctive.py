"""Autofix nesmi tvrdit, ze neco provedl, kdyz to jen simuloval.

- shoda s pravidlem auto_execute akci jen zaznamena (zustava ke schvaleni),
- stare akce "executed" od ai_auto, ktere byly jen simulaci, migrace preznaci,
- rucne zarazena akce musi mit cilovy stroj (driv "manual" -> server Sentinelu).
"""
import inspect
import os
import sqlite3
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import actions, state  # noqa: E402


class TestAutoExecuteNespousti(unittest.TestCase):

    def test_process_ai_proposal_nevola_ssh(self):
        src = inspect.getsource(actions.process_ai_proposal)
        self.assertNotIn('run_ssh_command_real(', src)
        self.assertNotIn('update_action_status(', src)
        self.assertIn('rule_match_simulated', src)


class TestMigraceSimulovanych(unittest.TestCase):

    def setUp(self):
        self._orig = state.DB_FILE
        fd, self.path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        state.DB_FILE = self.path
        state.init_db()

    def tearDown(self):
        state.DB_FILE = self._orig
        for suf in ('', '-wal', '-shm'):
            try:
                os.unlink(self.path + suf)
            except OSError:
                pass

    def test_preznaci_jen_simulace_od_ai_auto(self):
        c = sqlite3.connect(self.path)
        rows = [
            ('k1', 'ai_auto', 'executed', '[DRY RUN: action.mode=dry_run] Would execute'),
            ('k2', 'ai_auto', 'executed', 'real output'),
            ('k3', 'admin', 'executed', '[DRY RUN: x]'),
        ]
        for key, by, st, out in rows:
            c.execute("INSERT INTO actions (problem_key, cluster, node, command, status, output, executed_by) "
                      "VALUES (?, 'h', 'h', 'true', ?, ?, ?)", (key, st, out, by))
        c.commit()
        c.close()
        state.init_db()
        c = sqlite3.connect(self.path)
        st = dict(c.execute("SELECT problem_key, status FROM actions").fetchall())
        c.close()
        self.assertEqual(st, {'k1': 'simulated', 'k2': 'executed', 'k3': 'executed'})


class TestZaraditVyzadujeStroj(unittest.TestCase):

    def test_save_action_bez_stroje(self):
        from sentinel.routes import chat
        src = inspect.getsource(chat)
        self.assertNotIn('cluster="manual", node="manual"', src)
        self.assertIn("af_queue_need_host", src)


if __name__ == '__main__':
    unittest.main()
