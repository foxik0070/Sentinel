"""SC3: the Security Center opens findings for weak spots and closes them when they are gone."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, security_center as sc, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402
from tests.test_security_center import BAD, GOOD  # noqa: E402


class TestDesired(unittest.TestCase):
    def test_a_good_machine_wants_nothing_and_a_bad_one_the_serious_things(self):
        self.assertEqual(sc.desired("h", GOOD), {})
        d = sc.desired("h", BAD, {"kev_fix": 2, "critical_fix": 3})
        self.assertEqual({k.split("|")[2] for k in d}, {"eol", "root_ssh", "pw_ssh", "no_pw", "no_firewall", "no_fail2ban", "kev", "critical_cve"})
        self.assertNotIn("reboot", {k.split("|")[2] for k in d})            # the agent reports a waiting restart itself
        self.assertEqual(d["SECCENTER|h|no_pw"][:2], ("critical", "SECURITY"))
        self.assertEqual(d["SECCENTER|h|eol"][:2], ("high", "SECCENTER"))
        self.assertIn("bob", d["SECCENTER|h|no_pw"][2]); self.assertIn("bob", d["SECCENTER|h|no_pw"][3])

    def test_a_vulnerability_without_a_fix_is_no_finding(self):
        self.assertEqual({k.split("|")[2] for k in sc.desired("h", GOOD, {"kev_fix": 0, "critical_fix": 0})}, set())
        self.assertEqual({k.split("|")[2] for k in sc.desired("h", GOOD, {"kev_fix": 1, "critical_fix": 0})}, {"kev"})

    def test_texts_exist_in_both_languages(self):
        for key, (sev, ch, cs, en) in sc.desired("h", BAD, {"kev_fix": 1, "critical_fix": 1}).items():
            self.assertTrue(cs and en and cs != en, key)


class TestEvaluate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        base = os.path.splitext(state.DB_FILE)[0] + "_vulns.db"
        for suf in ("", "-wal", "-shm"):
            try:
                os.unlink(base + suf)
            except OSError:
                pass
        for i in state.get_active_issues():
            if str(i.get("key", "")).startswith("SECCENTER|"):
                state.resolve_problem(i["key"], reason="test")
        self._p = mock.patch("sentinel.notifier.notify")
        self._p.start()

    def tearDown(self):
        self._p.stop()

    def put(self, host, data, seen=None):
        c = vulndb._conn()
        with c:
            c.execute("INSERT OR REPLACE INTO posture VALUES (?,?,?,?,?)", (host, "h", seen or sc._now(), seen or sc._now(), json.dumps(data)))
        c.close()

    def keys(self):
        return sorted(i["key"] for i in state.get_active_issues() if str(i.get("key", "")).startswith("SECCENTER|"))

    def row(self, key):
        c = state._get_conn()
        try:
            return c.execute("SELECT severity, channel_type FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            c.close()

    def test_opens_sets_severity_and_closes_when_the_weak_spot_is_gone(self):
        self.put("sc-host", BAD)
        opened, closed = sc.evaluate()
        self.assertEqual(opened, 6)
        self.assertIn("SECCENTER|sc-host|eol", self.keys())
        self.assertEqual(self.row("SECCENTER|sc-host|no_pw"), ("critical", "SECURITY"))
        self.assertEqual(self.row("SECCENTER|sc-host|eol")[0], "high")
        self.put("sc-host", GOOD)                                   # everything fixed
        self.assertEqual(sc.evaluate()[0], 0)
        self.assertEqual(self.keys(), [])

    def test_only_the_fixed_ones_close(self):
        self.put("sc-host", BAD)
        sc.evaluate()
        fixed = json.loads(json.dumps(BAD)); fixed["ssh"]["permit_root_login"] = "no"
        self.put("sc-host", fixed)
        sc.evaluate()
        self.assertNotIn("SECCENTER|sc-host|root_ssh", self.keys())
        self.assertIn("SECCENTER|sc-host|eol", self.keys())

    def test_excluded_hosts_get_no_findings_and_a_silent_host_is_not_judged(self):
        self.put("mgmt-x", BAD)
        self.put("quiet-host", BAD, seen="2020-01-01T00:00:00Z")
        with mock.patch.object(config, "SECCENTER_EXCLUDE", ["mgmt*"]):
            sc.evaluate()
        self.assertEqual(self.keys(), [])
        with mock.patch.object(config, "SECCENTER_ENABLED", False):
            self.assertEqual(sc.evaluate(), (0, 0))

    def test_excluding_a_host_closes_what_was_open(self):
        self.put("mgmt-y", BAD)
        sc.evaluate()
        self.assertTrue(self.keys())
        with mock.patch.object(config, "SECCENTER_EXCLUDE", ["mgmt*"]):
            sc.evaluate()
        self.assertEqual(self.keys(), [])

    def test_the_text_follows_the_language(self):
        from sentinel import finding_text
        self.put("sc-host", BAD)
        sc.evaluate()
        key = "SECCENTER|sc-host|eol"
        iss = [i for i in state.get_active_issues() if i["key"] == key][0]
        details = iss.get("details")
        if isinstance(details, str):
            details = json.loads(details)
        txt_en = details["params"]["text_en"]
        self.assertIn("no longer gets fixes", txt_en)
        self.assertEqual(finding_text.text("x", "en", key=key, code="seccenter", params=details["params"]), txt_en)

    def test_a_human_can_ignore_a_finding_and_it_stays_ignored(self):
        self.put("sc-host", BAD)
        with mock.patch("sentinel.state_issues.is_ignored", side_effect=lambda k: k.endswith("|no_firewall")):
            sc.evaluate()
        self.assertNotIn("SECCENTER|sc-host|no_firewall", self.keys())


if __name__ == "__main__":
    unittest.main()
