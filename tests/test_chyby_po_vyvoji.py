"""Chyby, ktere zpusobil vyvoj (sweep zachytu 2026-12-03)."""
import re
import sys
import types
import unittest
from unittest import mock

from sentinel import config


def _ignoruje(radek):
    return any(re.search(p, radek, re.IGNORECASE) for p in config.SYS_ERR_IGNORE_PATTERNS)


class IgnorovanySum(unittest.TestCase):
    def test_imklog_v_lxc(self):
        self.assertTrue(_ignoruje("Dec 03 08:42:56 gitea rsyslogd[1655033]: imklog: cannot open kernel log (/proc/kmsg): Permission denied."))

    def test_vedome_prava_unitu(self):
        self.assertTrue(_ignoruje("rpi5 systemd[1]: Configuration file /usr/lib/systemd/system/sentinel-alert.service is marked world-inaccessible. This has no effect"))

    def test_cizi_unit_se_neignoruje(self):
        self.assertFalse(_ignoruje("systemd[1]: Configuration file /usr/lib/systemd/system/nginx.service is marked world-inaccessible."))

    def test_skutecna_chyba_projde(self):
        self.assertFalse(_ignoruje("kernel: EXT4-fs error (device sda1): ext4_find_entry"))


class LdapReinit(unittest.TestCase):
    """Reload configu bezi ve vlakne watcheru bez kontextu aplikace."""

    def test_bez_kontextu_pouzije_ulozenou_aplikaci(self):
        from sentinel import auth, watcher
        app = types.SimpleNamespace(config={})
        vytvoreno = []
        modul = types.ModuleType("flask_ldap3_login")
        modul.LDAP3LoginManager = lambda a: vytvoreno.append(a) or "mgr"
        with mock.patch.dict(sys.modules, {"flask_ldap3_login": modul}), \
             mock.patch.object(config, "LDAP_ENABLED", True, create=True), \
             mock.patch.object(config, "LDAP_HOST", "ldap.example.org", create=True), \
             mock.patch.object(auth, "ldap_app", app, create=True), \
             mock.patch.object(watcher.utils, "log_message") as log:
            watcher._reinit_ldap()
        self.assertEqual(vytvoreno, [app])
        self.assertEqual(app.config["LDAP_HOST"], "ldap://ldap.example.org")
        self.assertFalse(any("failed" in str(c) for c in log.call_args_list))

    def test_dnspython_je_v_zavislostech(self):
        import os
        req = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "requirements.txt")).read()
        self.assertIn("dnspython", req)


if __name__ == "__main__":
    unittest.main()
