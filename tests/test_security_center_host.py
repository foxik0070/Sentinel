"""Security Center: one machine in detail, accepted risks, posture history, the AI analysis."""
import base64
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, security_center as sc, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402
from tests.test_security_center import BAD, GOOD  # noqa: E402

PATH = "/api/v1/agent/ingest"


class TestHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.host = "detail-host-01"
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

    def _admin(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def put(self, data):
        c = vulndb._conn()
        with c:
            c.execute("INSERT OR REPLACE INTO posture VALUES (?,?,?,?,?)", (self.host, "h", sc._now(), sc._now(), json.dumps(data)))
            c.execute("INSERT OR REPLACE INTO inventory VALUES (?,?,?,?,?,?,?,?,?,?)", (self.host, "debian", "13", "6.1", "deb", "x", 2, sc._now(), sc._now(),
                      json.dumps([["libfoo1", "1.0", "amd64", "libfoo", "1.0"], ["bar", "2", "all", "bar", "2"]])))
            c.execute("DELETE FROM host_vulns WHERE host = ?", (self.host,))
            c.execute("INSERT INTO host_vulns VALUES (?,?,?,?,?,?,?,?,?,?,?)", (self.host, "CVE-2099-1", "A", "libfoo", "1.0", "2.0", "critical", 1, 0, 0.5, "s"))
        c.close()

    def test_detail_has_everything_and_fixes_are_text(self):
        self.put(BAD)
        r = self.client.get("/api/security_center/host/" + self.host, headers=self._admin())
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual((d["host"], d["level"]), (self.host, "high"))
        self.assertEqual([p["name"] for p in d["packages"]], ["libfoo1", "bar"])
        self.assertEqual(d["vulns"][0]["cve"], "CVE-2099-1")
        self.assertIn("kev", d["flags"])
        self.assertTrue(any("PermitRootLogin" in c for c in d["fixes"]["root_ssh"]))
        self.assertIn("passwd -l bob", d["fixes"]["no_pw"])
        self.assertTrue(any("apt-get" in c for c in d["fixes"]["no_firewall"]))
        self.assertEqual(self.client.get("/api/security_center/host/unknown-host-zz", headers=self._admin()).status_code, 404)
        self.assertEqual(self.client.get("/api/security_center/host/..%2Fx", headers=self._admin()).status_code, 404)

    def test_posture_history_records_changes_only(self):
        self.put(BAD)
        sc.evaluate()
        sc.evaluate()                                              # unchanged: no new row
        self.put(GOOD)
        sc.evaluate()
        h = self.client.get("/api/security_center/host/" + self.host, headers=self._admin()).get_json()["history"]
        self.assertEqual(len(h), 2)
        self.assertIn("eol", h[1]["added"]); self.assertIn("eol", h[0]["removed"])

    def test_accepting_a_risk_closes_its_finding_and_leaves_the_rest(self):
        self.put(BAD)
        sc.evaluate()
        key = "SECCENTER|%s|eol" % self.host
        self.assertIn(key, [i["key"] for i in state.get_active_issues()])
        r = self.client.post("/api/security_center/accept", json={"hosts": [self.host], "flag": "eol", "note": "supplier replaces it in spring", "days": 30}, headers=self._admin())
        self.assertEqual((r.status_code, r.get_json()["accepted"]), (200, 1))
        keys = [i["key"] for i in state.get_active_issues()]
        self.assertNotIn(key, keys); self.assertIn("SECCENTER|%s|root_ssh" % self.host, keys)
        d = self.client.get("/api/security_center/host/" + self.host, headers=self._admin()).get_json()
        self.assertNotIn("eol", d["flags"]); self.assertEqual(d["accepted"]["eol"]["note"], "supplier replaces it in spring")
        o = [h for h in self.client.get("/api/security_center", headers=self._admin()).get_json()["hosts"] if h["host"] == self.host][0]
        self.assertEqual(o["accepted"], ["eol"])
        r = self.client.post("/api/security_center/revoke", json={"host": self.host, "flag": "eol"}, headers=self._admin())
        self.assertEqual(r.get_json()["revoked"], 1)
        self.assertIn(key, [i["key"] for i in state.get_active_issues()])

    def test_an_expired_acceptance_no_longer_counts(self):
        self.put(BAD)
        sc.accept([self.host], "eol", "old", 30, "x")
        c = vulndb._conn()
        with c:
            c.execute("UPDATE risk_accepted SET until = '2020-01-01' WHERE host = ?", (self.host,))
        c.close()
        self.assertEqual(sc.accepted_flags(self.host), {})

    def test_bad_input_to_accept_is_refused(self):
        for body in ({}, {"hosts": ["h"], "flag": "nonsense", "note": "x", "days": 5}, {"hosts": ["h"], "flag": "eol", "note": "x", "days": "many"}, {"hosts": ["../x"], "flag": "eol"}):
            self.assertEqual(self.client.post("/api/security_center/accept", json=body, headers=self._admin()).status_code, 400)

    def test_ai_analysis_marks_machine_data_as_untrusted_and_is_admin_only(self):
        self.put(BAD)
        with mock.patch("sentinel.chat_service.ChatService.execute_ollama", return_value="Fix SSH first.") as ai:
            r = self.client.post("/api/security_center/host/%s/analyze" % self.host, headers=self._admin())
        self.assertEqual((r.status_code, r.get_json()["reply"]), (200, "Fix SSH first."))
        prompt = ai.call_args[0][0]
        self.assertIn("UNTRUSTED", prompt); self.assertIn("CVE-2099-1", prompt)
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            for m, u in (("get", "/api/security_center/host/" + self.host), ("post", "/api/security_center/accept"), ("post", "/api/security_center/revoke"), ("post", "/api/security_center/host/%s/analyze" % self.host)):
                self.assertEqual(getattr(self.client, m)(u, headers=h).status_code, 403, u)

    def test_a_machine_name_in_the_data_cannot_become_markup(self):
        evil = json.loads(json.dumps(GOOD)); evil["os"]["name"] = "<img src=x onerror=alert(1)>"
        self.put(evil)
        d = self.client.get("/api/security_center/host/" + self.host, headers=self._admin()).get_json()
        self.assertEqual(d["posture"]["os"]["name"], "<img src=x onerror=alert(1)>")      # stored as text; the window escapes it (script-seccenter.js _scE)


if __name__ == "__main__":
    unittest.main()


class TestCard(TestHost):
    def test_the_finding_card_opens_the_machine_window(self):
        self.put(BAD)
        sc.evaluate()
        r = self.client.get("/api/modal_issues/agent", headers=self._admin())
        r2 = self.client.get("/api/modal_issues/security", headers=self._admin())
        self.assertEqual((r.status_code, r2.status_code), (200, 200), (r.get_data(as_text=True)[:300], r2.get_data(as_text=True)[:300]))
        page = r2.get_json()["html"]
        self.assertIn("openSecCenterHost(&quot;%s&quot;)" % self.host, page)
