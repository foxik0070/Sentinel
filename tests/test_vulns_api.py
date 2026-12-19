"""Package inventory from an agent -> stored and matched -> API for administrators only."""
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
from tests.test_vulndb import make_zip, rec  # noqa: E402

PATH = "/api/v1/agent/ingest"


class TestVulnsApi(unittest.TestCase):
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
        self.host, self.token = "vuln-host-01", "v" * 64
        state.register_new_agent(self.host, self.token)
        for suffix in ("_vulns.db", "_vulns.db-wal", "_vulns.db-shm"):
            try:
                os.unlink(os.path.splitext(state.DB_FILE)[0] + suffix)
            except OSError:
                pass
        z = os.path.join(tempfile.mkdtemp(), "x.zip")
        make_zip(z, [rec("EX-1", "Debian:13", "libfoo", [{"introduced": "0"}, {"fixed": "2.0-1"}])])
        vulndb.import_zip(z, lambda e: e.startswith("Debian:13"), None)

    def _admin(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def _send(self, pkg):
        with mock.patch("threading.Thread"):
            r = self.client.post(PATH, json={"hostname": self.host, "events": [], "packages": pkg}, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    PKG = {"hash": "h1", "kind": "deb", "os_id": "debian", "os_version": "13", "kernel": "6.1",
           "items": [["libfoo1", "1.0-1", "amd64", "libfoo", "1.0-1"], ["bar", "1", "all", "bar", "1"]]}

    def test_inventory_is_stored_matched_and_listed(self):
        self._send(self.PKG)
        r = self.client.get("/api/vulns/overview", headers=self._admin())
        self.assertEqual(r.status_code, 200)
        h = [x for x in r.get_json()["hosts"] if x["host"] == self.host][0]
        self.assertEqual((h["packages"], h["total"], h["fixable"], h["supported"]), (2, 1, 1, True))
        f = self.client.get("/api/vulns/host/" + self.host, headers=self._admin()).get_json()["findings"]
        self.assertEqual((f[0]["cve"], f[0]["package"], f[0]["installed"], f[0]["fixed"]), ("CVE-2099-0001", "libfoo", "1.0-1", "2.0-1"))

    def test_hash_only_report_keeps_the_stored_list(self):
        self._send(self.PKG)
        self._send({"hash": "h1", "kind": "deb", "os_id": "debian", "os_version": "13", "kernel": "6.1"})
        f = self.client.get("/api/vulns/host/" + self.host, headers=self._admin()).get_json()["findings"]
        self.assertEqual(len(f), 1)

    def test_a_new_list_replaces_the_results(self):
        self._send(self.PKG)
        fixed = dict(self.PKG, hash="h2", items=[["libfoo1", "2.0-1", "amd64", "libfoo", "2.0-1"]])
        self._send(fixed)
        self.assertEqual(self.client.get("/api/vulns/host/" + self.host, headers=self._admin()).get_json()["findings"], [])

    def test_garbage_is_ignored(self):
        for bad in ({"items": "x"}, {"items": [["only-one"]]}, {"items": [[1, 2]]}, {"hash": "h"}, []):
            self._send(bad if isinstance(bad, dict) else {})
        self.assertEqual([x.get("no_inventory") for x in self.client.get("/api/vulns/overview", headers=self._admin()).get_json()["hosts"] if x["host"] == self.host], [True])

    def test_machines_without_an_inventory_are_listed_and_marked(self):
        o = self.client.get("/api/vulns/overview", headers=self._admin()).get_json()["hosts"]
        mine = [x for x in o if x["host"] == self.host]
        self.assertEqual((len(mine), mine[0]["no_inventory"], mine[0]["total"]), (1, True, 0))
        self._send(self.PKG)
        mine = [x for x in self.client.get("/api/vulns/overview", headers=self._admin()).get_json()["hosts"] if x["host"] == self.host]
        self.assertEqual((len(mine), mine[0].get("no_inventory")), (1, None))

    def test_only_administrators_see_it(self):
        self._send(self.PKG)
        self.assertIn(self.client.get("/api/vulns/overview").status_code, (401, 302))
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            for url in ("/api/vulns/overview", "/api/vulns/host/" + self.host):
                self.assertEqual(self.client.get(url, headers=h).status_code, 403)
            self.assertEqual(self.client.post("/api/vulns/refresh", headers=h).status_code, 403)
        self.assertEqual(self.client.get("/api/vulns/host/..%2Fx", headers=self._admin()).status_code, 404)

    def test_disabled_by_config(self):
        with mock.patch.object(config, "VULN_ENABLED", False):
            self._send(self.PKG)
        self.assertEqual([x.get("no_inventory") for x in self.client.get("/api/vulns/overview", headers=self._admin()).get_json()["hosts"] if x["host"] == self.host], [True])


if __name__ == "__main__":
    unittest.main()
