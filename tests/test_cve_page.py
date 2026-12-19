"""CVE page: local data, on-demand description (cached, switchable, never raises), access, id validation, by-CVE list."""
import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class Base(unittest.TestCase):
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
        for suf in ("", "-wal", "-shm"):
            try:
                os.unlink(vulndb.path() + suf)
            except OSError:
                pass
        vulndb._fetch_fail.clear()
        c = vulndb._conn()
        c.execute("INSERT INTO adv VALUES ('RHSA-2026:1', 'openssl: heap overflow', 'high', '2026-01-02', 'CVE-2026-0001,CVE-2026-0002')")
        c.execute("INSERT INTO adv VALUES ('DSA-1', 'other', 'low', '2026-01-03', 'CVE-2026-0003')")
        c.execute("INSERT INTO adv_pkg VALUES ('Red Hat:9', 'openssl', 'RHSA-2026:1', '', '3.0.7-2', 'high')")
        c.execute("INSERT INTO kev VALUES ('CVE-2026-0001', '2026-02-01', 1, 'OpenSSL overflow')")
        c.execute("INSERT INTO epss VALUES ('CVE-2026-0001', 0.42, 0.97)")
        c.execute("INSERT INTO host_vulns VALUES ('srv1', 'CVE-2026-0001', 'RHSA-2026:1', 'openssl', '3.0.1', '3.0.7-2', 'high', 1, 1, 0.42, 'openssl: heap overflow')")
        c.execute("INSERT INTO host_vulns VALUES ('srv2', 'CVE-2026-0001', 'RHSA-2026:1', 'openssl', '3.0.2', '3.0.7-2', 'high', 1, 1, 0.42, 'openssl: heap overflow')")
        c.execute("INSERT INTO host_vulns VALUES ('srv2', 'CVE-2026-0003', 'DSA-1', 'bash', '5.0', '', 'low', 0, 0, NULL, 'other')")
        c.commit(); c.close()


class TestDetail(Base):
    def test_local_data(self):
        d = vulndb.cve_detail("CVE-2026-0001", fetch=False)
        self.assertTrue(d["known"] and d["is_cve"]); self.assertEqual(d["severity"], "high")
        self.assertEqual(d["kev"]["name"], "OpenSSL overflow"); self.assertTrue(d["kev"]["ransomware"])
        self.assertEqual(d["epss"]["pct"], 0.97); self.assertEqual([h["host"] for h in d["hosts"]], ["srv1", "srv2"])
        self.assertEqual(d["packages"][0]["fixed"], "3.0.7-2"); self.assertEqual(d["advisories"][0]["id"], "RHSA-2026:1")
        self.assertEqual(vulndb.cve_detail("CVE-2026-0003", fetch=False)["advisories"][0]["id"], "DSA-1")

    def test_vendor_severity_words_are_normalized(self):
        c = vulndb._conn(); c.execute("INSERT INTO adv VALUES ('RHSA-2026:9', 's', 'Important', '2026-01-01', 'CVE-2026-0009')"); c.commit(); c.close()
        d = vulndb.cve_detail("CVE-2026-0009", fetch=False)
        self.assertEqual(d["severity"], "high"); self.assertEqual(d["advisories"][0]["severity"], "high")

    def test_a_cve_id_is_not_a_pattern(self):
        self.assertEqual(vulndb.cve_detail("CVE-2026-000%", fetch=False)["advisories"], [])

    def test_description_is_fetched_once_and_cached(self):
        body = json.dumps({"details": "A long description.", "aliases": ["CVE-2026-0001"], "references": [{"type": "WEB", "url": "https://example.org/a"}, {"type": "WEB", "url": "javascript:alert(1)"}]}).encode()
        resp = mock.Mock(); resp.read.return_value = body
        with mock.patch("urllib.request.urlopen", return_value=resp) as u:
            a = vulndb.cve_detail("CVE-2026-0001")
            b = vulndb.cve_detail("CVE-2026-0001")
        self.assertEqual(u.call_count, 1)
        self.assertEqual(a["text"]["details"], "A long description."); self.assertEqual(b["text"]["details"], "A long description.")
        self.assertEqual([r["url"] for r in a["text"]["refs"]], ["https://example.org/a"])        # only https references
        self.assertIn("RHSA-2026%3A1", u.call_args[0][0].full_url)                                  # the advisory we hold is asked first

    def test_offline_is_not_an_error_and_is_not_retried_at_once(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")) as u:
            self.assertIsNone(vulndb.cve_detail("CVE-2026-0001")["text"])
            n = u.call_count
            vulndb.cve_detail("CVE-2026-0001")
        self.assertEqual(u.call_count, n)

    def test_the_switch_keeps_it_local(self):
        with mock.patch.object(config, "VULN_FETCH_DETAILS", False), mock.patch("urllib.request.urlopen") as u:
            self.assertIsNone(vulndb.cve_detail("CVE-2026-0001")["text"])
        u.assert_not_called()

    def test_list_by_cve_puts_kev_first_with_machine_counts(self):
        rows = vulndb.cve_list()
        self.assertEqual(rows[0]["cve"], "CVE-2026-0001"); self.assertEqual(rows[0]["hosts"], 2); self.assertTrue(rows[0]["kev"])
        self.assertFalse(rows[1]["fixable"])

    def test_ids(self):
        self.assertTrue(vulndb.valid_id("CVE-2026-0001")); self.assertTrue(vulndb.valid_id("RHSA-2026:1"))
        for bad in ("", "../x", "a b", "x" * 200, "CVE-2026-1;DROP"):
            self.assertFalse(vulndb.valid_id(bad))


class TestApi(Base):
    def _h(self, u=None, pw=None):
        return {"Authorization": "Basic " + base64.b64encode(f"{u or config.WEB_USER}:{pw or config.WEB_PASS}".encode()).decode()}

    def test_api(self):
        c = self.app.test_client()
        with mock.patch.object(config, "VULN_FETCH_DETAILS", False):
            r = c.get("/api/vulns/cve/CVE-2026-0001", headers=self._h())
            self.assertEqual(r.status_code, 200); self.assertEqual(r.get_json()["hosts"][0]["host"], "srv1")
            self.assertEqual(c.get("/api/vulns/cve/CVE-2099-9999", headers=self._h()).status_code, 404)
            self.assertEqual(c.get("/api/vulns/cve/a%20b", headers=self._h()).status_code, 400)
        self.assertEqual(c.get("/api/vulns/cves", headers=self._h()).get_json()["cves"][0]["cve"], "CVE-2026-0001")

    def test_viewer_is_refused(self):
        c = self.app.test_client()
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = self._h("viewer", "a-real-viewer-password-1")
            self.assertEqual(c.get("/api/vulns/cve/CVE-2026-0001", headers=h).status_code, 403)
            self.assertEqual(c.get("/api/vulns/cves", headers=h).status_code, 403)


if __name__ == "__main__":
    unittest.main()
