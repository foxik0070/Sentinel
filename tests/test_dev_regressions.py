"""Bugs introduced during development (sweep of findings 2026-12-03)."""
import re
import sys
import types
import unittest
from unittest import mock

from sentinel import config


def _is_ignored(line):
    return any(re.search(p, line, re.IGNORECASE) for p in config.SYS_ERR_IGNORE_PATTERNS)


class IgnoredNoise(unittest.TestCase):
    def test_imklog_in_lxc(self):
        self.assertTrue(_is_ignored("Dec 03 08:42:56 gitea rsyslogd[1655033]: imklog: cannot open kernel log (/proc/kmsg): Permission denied."))

    def test_deliberate_unit_permissions(self):
        self.assertTrue(_is_ignored("rpi5 systemd[1]: Configuration file /usr/lib/systemd/system/sentinel-alert.service is marked world-inaccessible. This has no effect"))

    def test_other_unit_is_not_ignored(self):
        self.assertFalse(_is_ignored("systemd[1]: Configuration file /usr/lib/systemd/system/nginx.service is marked world-inaccessible."))

    def test_real_error_passes(self):
        self.assertFalse(_is_ignored("kernel: EXT4-fs error (device sda1): ext4_find_entry"))


class LdapReinit(unittest.TestCase):
    """Config reload runs in the watcher thread without an application context."""

    def test_without_context_uses_stored_app(self):
        from sentinel import auth, watcher
        app = types.SimpleNamespace(config={})
        created = []
        module = types.ModuleType("flask_ldap3_login")
        module.LDAP3LoginManager = lambda a: created.append(a) or "mgr"
        with mock.patch.dict(sys.modules, {"flask_ldap3_login": module}), \
             mock.patch.object(config, "LDAP_ENABLED", True, create=True), \
             mock.patch.object(config, "LDAP_HOST", "ldap.example.org", create=True), \
             mock.patch.object(auth, "ldap_app", app, create=True), \
             mock.patch.object(watcher.utils, "log_message") as log:
            watcher._reinit_ldap()
        self.assertEqual(created, [app])
        self.assertEqual(app.config["LDAP_HOST"], "ldap://ldap.example.org")
        self.assertFalse(any("failed" in str(c) for c in log.call_args_list))

    def test_dnspython_is_in_requirements(self):
        import os
        req = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "requirements.txt")).read()
        self.assertIn("dnspython", req)


if __name__ == "__main__":
    unittest.main()
