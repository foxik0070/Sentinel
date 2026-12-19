"""Regression: `run_ssh_command_real` must be callable.

The bug this guards: a local `from . import safety` inside the function made
`safety` a local variable for the WHOLE body, so `safety.is_blocked()` thirty
lines above failed with UnboundLocalError. It broke ALL execution of SSH
commands — auto-remediation, manual actions and diagnostics.

938 tests did not catch it, because none called `run_ssh_command_real` up to
that point. This test calls the real function with a faked subprocess, so it
goes through the whole body including all branches.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import actions


class _Result:
    def __init__(self, rc=0, out='ok', err=''):
        self.returncode, self.stdout, self.stderr = rc, out, err


class TestRunSshCommandReal(unittest.TestCase):
    """The whole function body is walked — the bug was between the lines, not in the return."""

    def setUp(self):
        # DEBUG_MODE would push the run into the dry-run branch and miss the test
        self._args = getattr(actions.config, 'ARGS', {})
        actions.config.ARGS = {}

    def tearDown(self):
        actions.config.ARGS = self._args

    def test_internal_readonly_command_executes(self):
        """internal=True skips the allowlist, but must pass the safety check."""
        with patch.object(actions.subprocess, 'run', return_value=_Result(out='sentinel')):
            ok, out = actions.run_ssh_command_real('docs', 'id -nG', internal=True)
        self.assertTrue(ok)
        self.assertIn('sentinel', out)

    def test_dangerous_command_never_executes(self):
        """A risky command falls into dry-run: returns True but runs NOTHING.

        This is exactly where the wrong import was — `safety.is_blocked()` is
        right at the start of the function body.
        """
        with patch.object(actions.subprocess, 'run', return_value=_Result()) as run:
            ok, out = actions.run_ssh_command_real('docs', 'rm -rf /', internal=False)
        self.assertIn('DRY RUN', out)
        run.assert_not_called()          # key point: it never reached SSH

    def test_non_allowlisted_command_blocked_with_explanation(self):
        with patch.object(actions.subprocess, 'run', return_value=_Result()):
            ok, out = actions.run_ssh_command_real(
                'docs', 'some-unknown-command --flag', internal=False)
        self.assertFalse(ok)
        self.assertIn('BLOCKED', out)

    def test_failed_command_returns_stderr(self):
        with patch.object(actions.subprocess, 'run',
                          return_value=_Result(rc=1, out='', err='permission denied')):
            ok, out = actions.run_ssh_command_real('docs', 'df -h', internal=True)
        self.assertFalse(ok)
        self.assertIn('denied', out)

    def test_timeout_handled(self):
        with patch.object(actions.subprocess, 'run',
                          side_effect=actions.subprocess.TimeoutExpired('ssh', 30)):
            ok, out = actions.run_ssh_command_real('docs', 'df -h', internal=True)
        self.assertFalse(ok)
        self.assertIn('Timeout', out)

    def test_exception_handled(self):
        with patch.object(actions.subprocess, 'run', side_effect=OSError('boom')):
            ok, out = actions.run_ssh_command_real('docs', 'df -h', internal=True)
        self.assertFalse(ok)
        self.assertIn('Exception', out)

    def test_module_level_names_not_shadowed(self):
        """Core of the regression: a local import must not shadow the module-level one.

        If some branch imported `safety`, `state`, `utils` or `config` again,
        Python would make them local variables for the whole body and an
        earlier use would fail with UnboundLocalError.
        """
        import inspect
        src = inspect.getsource(actions.run_ssh_command_real)
        for name in ('safety', 'state', 'utils', 'config'):
            self.assertNotIn(f'import {name}', src.replace('from . import policy', ''),
                             f"local import '{name}' shadows the module-level one — "
                             f"UnboundLocalError on an earlier use")

    def test_stdout_kept_on_nonzero_exit(self):
        """`systemctl status` returns 3 for a unit that is not running — and the text is in STDOUT.

        The stdout used to be discarded and diagnostics returned nothing exactly
        when a problem existed.
        """
        with patch.object(actions.subprocess, 'run',
                          return_value=_Result(rc=3, out='Active: failed', err='')):
            ok, out = actions.run_ssh_command_real('docs', 'systemctl status x', internal=True)
        self.assertFalse(ok)
        self.assertIn('Active: failed', out)

    def test_both_streams_kept(self):
        with patch.object(actions.subprocess, 'run',
                          return_value=_Result(rc=1, out='output', err='warning')):
            _, out = actions.run_ssh_command_real('docs', 'df -h', internal=True)
        self.assertIn('output', out)
        self.assertIn('warning', out)

    def test_empty_output_reports_exit_code(self):
        with patch.object(actions.subprocess, 'run', return_value=_Result(rc=7, out='', err='')):
            _, out = actions.run_ssh_command_real('docs', 'df -h', internal=True)
        self.assertIn('7', out)

class TestFixAttemptRecording(unittest.TestCase):
    """486: what is recorded as a fix attempt."""

    def setUp(self):
        self._args = getattr(actions.config, 'ARGS', {})
        actions.config.ARGS = {}
        self.recorded, self.closed = [], []
        self._get = actions.state.get_action
        self._rec = actions.state.record_fix_attempt
        self._close = actions.state.close_fix_attempt
        actions.state.get_action = lambda aid: {
            'id': aid, 'problem_key': 'K1', 'node': 'rpi', 'mode': 'approved',
            'executed_by': 'foxik'}
        actions.state.record_fix_attempt = lambda **kw: (self.recorded.append(kw), 7)[1]
        actions.state.close_fix_attempt = lambda aid, st, detail='': self.closed.append((aid, st))

    def tearDown(self):
        actions.config.ARGS = self._args
        actions.state.get_action = self._get
        actions.state.record_fix_attempt = self._rec
        actions.state.close_fix_attempt = self._close

    def test_success_recorded_as_pending(self):
        with patch.object(actions.subprocess, 'run', return_value=_Result(rc=0, out='ok')):
            actions.run_ssh_command_real('rpi', 'systemctl restart x', action_id=1)
        self.assertEqual(len(self.recorded), 1)
        self.assertEqual(self.closed, [])          # verified later

    def test_executed_but_failed_recorded_as_failed(self):
        """The command ran and returned non-zero \u2014 we already know it did not help."""
        with patch.object(actions.subprocess, 'run',
                          return_value=_Result(rc=1, out='', err='Job failed')):
            actions.run_ssh_command_real('rpi', 'systemctl restart x', action_id=1)
        self.assertEqual(len(self.recorded), 1)
        self.assertEqual(self.closed, [(7, 'failed')])

    def test_dry_run_not_recorded(self):
        """Nothing happened \u2014 nothing to verify."""
        with patch.object(actions.subprocess, 'run', return_value=_Result()) as run:
            actions.run_ssh_command_real('rpi', 'rm -rf /', action_id=1)
        run.assert_not_called()
        self.assertEqual(self.recorded, [])

    def test_timeout_not_recorded(self):
        with patch.object(actions.subprocess, 'run',
                          side_effect=actions.subprocess.TimeoutExpired('ssh', 30)):
            actions.run_ssh_command_real('rpi', 'systemctl restart x', action_id=1)
        self.assertEqual(self.recorded, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)


class TestSshTargetResolution(unittest.TestCase):
    """The command must go to the MACHINE, not to a group name.

    Action #557: the capture had cluster='OTHER' (default for hosts without a
    mapping) and node='rpi'. The cluster was passed to SSH, so `ssh other`
    ran and ended with "Could not resolve hostname other".
    """

    def setUp(self):
        from sentinel import actions, config
        self.actions, self.config = actions, config
        self._orig = getattr(config, 'INFRASTRUCTURE_MAPPING', [])

    def tearDown(self):
        self.config.INFRASTRUCTURE_MAPPING = self._orig

    def test_node_wins_over_group_cluster(self):
        self.config.INFRASTRUCTURE_MAPPING = []
        target, why = self.actions._resolve_ssh_target('OTHER', 'rpi')
        self.assertEqual(target, 'rpi')
        self.assertIn('node', why)

    def test_group_without_node_is_refused(self):
        """A clear refusal is better than SSH to a group name."""
        self.config.INFRASTRUCTURE_MAPPING = []
        self.assertIsNone(self.actions._resolve_ssh_target('OTHER', None)[0])
        self.assertIsNone(self.actions._resolve_ssh_target('INFRA', None)[0])

    def test_mapping_has_priority(self):
        self.config.INFRASTRUCTURE_MAPPING = [{'name': 'cluster-a', 'mgmt_node': 'mgmt.cluster-a'}]
        self.assertEqual(self.actions._resolve_ssh_target('cluster-a', 'login1')[0], 'mgmt.cluster-a')

    def test_localhost_stays_local(self):
        """Internal server diagnostics must not break."""
        self.config.INFRASTRUCTURE_MAPPING = []
        for c in ('localhost', 'manual', ''):
            with self.subTest(cluster=c):
                self.assertEqual(self.actions._resolve_ssh_target(c, None)[0], 'localhost')

    def test_unmapped_cluster_used_as_hostname(self):
        """The original behaviour for a hostname in the cluster field stays."""
        self.config.INFRASTRUCTURE_MAPPING = []
        self.assertEqual(self.actions._resolve_ssh_target('rpi', None)[0], 'rpi')


class TestIngestHonoursSeverity(unittest.TestCase):
    """The sender may state the severity itself.

    Severity used to be derived only from the channel, so expected noise
    (honeypot hits from the internet, 254 in one morning) had the same weight
    as a real incident and drowned it in the list.
    """

    def test_ingest_calls_set_severity_for_explicit_value(self):
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'sentinel', 'routes', 'agents.py'), encoding='utf-8').read()
        self.assertIn('alert.get("severity")', src)
        self.assertIn('state.set_issue_severity(unique_key, _sev)', src)

    def test_only_known_severities_are_stored(self):
        """set_issue_severity checks its vocabulary, so a typo is not stored."""
        from sentinel import state
        self.assertFalse(state.set_issue_severity('DOES_NOT_EXIST|x', 'very_high'))
