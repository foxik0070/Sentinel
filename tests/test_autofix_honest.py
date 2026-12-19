"""Autofix must not claim it did something when it only simulated it.

- a match with an auto_execute rule only records the action (it stays for approval),
- old "executed" actions from ai_auto that were only simulations are relabelled by a migration,
- a manually queued action must have a target machine (formerly "manual" -> the Sentinel server).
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


class TestAutoExecuteDoesNotRun(unittest.TestCase):

    def test_process_ai_proposal_does_not_call_ssh(self):
        src = inspect.getsource(actions.process_ai_proposal)
        self.assertNotIn('run_ssh_command_real(', src)
        self.assertNotIn('update_action_status(', src)
        self.assertIn('rule_match_simulated', src)


class TestSimulatedMigration(unittest.TestCase):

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

    def test_relabels_only_simulations_from_ai_auto(self):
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


class TestQueueRequiresHost(unittest.TestCase):

    def test_save_action_without_host(self):
        from sentinel.routes import chat
        src = inspect.getsource(chat)
        self.assertNotIn('cluster="manual", node="manual"', src)
        self.assertIn("af_queue_need_host", src)


if __name__ == '__main__':
    unittest.main()
