"""Regression: _try_auto_remediate crashed with NameError (check_command_allowed).

The function is defined in state_agents, but state_issues called it unqualified —
every auto-remediation attempt ended in except with
'name check_command_allowed is not defined' (5x in the production log in a week).
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_issues


class TestAutoRemediateAllowlist(unittest.TestCase):
    def test_allowlist_check_is_reached_without_nameerror(self):
        """storage_detector → 'mount -a' → must get as far as the allowlist check."""
        allow = MagicMock(return_value=None)   # not in the allowlist → early return
        with patch.object(state_issues, "has_auto_remediation_attempted", return_value=False), \
             patch("sentinel.state_agents.check_command_allowed", allow), \
             patch.object(state_issues, "logger"):
            state_issues._try_auto_remediate("K|1", "host1", "storage_detector", "mount failed", {})
        allow.assert_called_once_with("mount -a")

    def test_not_auto_execute_does_not_run_ssh(self):
        """A rule without auto_execute=1 must not run over SSH."""
        allow = MagicMock(return_value={"pattern": "mount -a", "auto_execute": 0})
        with patch.object(state_issues, "has_auto_remediation_attempted", return_value=False), \
             patch("sentinel.state_agents.check_command_allowed", allow), \
             patch("sentinel.actions.run_ssh_command_real") as ssh, \
             patch.object(state_issues, "logger"):
            state_issues._try_auto_remediate("K|2", "host1", "storage_detector", "mount failed", {})
        allow.assert_called_once()
        ssh.assert_not_called()

    def test_blocked_by_safety_classifier_does_not_run_ssh(self):
        """Even with auto_execute=1 the safety classifier must stop a risky command."""
        allow = MagicMock(return_value={"pattern": "mount -a", "auto_execute": 1})
        with patch.object(state_issues, "has_auto_remediation_attempted", return_value=False), \
             patch("sentinel.state_agents.check_command_allowed", allow), \
             patch("sentinel.safety.is_blocked", return_value=True), \
             patch("sentinel.actions.run_ssh_command_real") as ssh, \
             patch.object(state_issues, "logger"):
            state_issues._try_auto_remediate("K|3", "host1", "storage_detector", "mount failed", {})
        ssh.assert_not_called()

    def test_already_attempted_is_skipped(self):
        """A second attempt for the same key must not be repeated."""
        allow = MagicMock()
        with patch.object(state_issues, "has_auto_remediation_attempted", return_value=True), \
             patch("sentinel.state_agents.check_command_allowed", allow):
            state_issues._try_auto_remediate("K|4", "host1", "storage_detector", "x", {})
        allow.assert_not_called()

    def test_availability_detector_never_remediates(self):
        """An unreachable host cannot be fixed with an SSH command — must stop earlier."""
        allow = MagicMock()
        with patch.object(state_issues, "has_auto_remediation_attempted", return_value=False), \
             patch("sentinel.state_agents.check_command_allowed", allow):
            state_issues._try_auto_remediate("K|5", "h", "availability_detector", "down", {})
        allow.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
