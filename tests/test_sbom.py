"""CycloneDX 1.5 export of the package inventories and the vulnerabilities found in them (synthetic data only)."""
import base64
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, sbom, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402
from tests.test_vulndb import make_zip, rec  # noqa: E402

PATH = "/api/v1/agent/ingest"
PKG = {"hash": "h1", "kind": "deb", "os_id": "debian", "os_version": "13", "kernel": "6.1",
       "items": [["libfoo1", "1.0-1", "amd64", "libfoo", "1.0-1"], ["bar", "1:2.0+dfsg-1~b1", "all", "bar", "1:2.0+dfsg-1~b1"]]}


class TestSbom(unittest.TestCase):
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
        for suffix in ("_vulns.db", "_vulns.db-wal", "_vulns.db-shm"):
            try:
                os.unlink(os.path.splitext(state.DB_FILE)[0] + suffix)
            except OSError:
                pass
        z = os.path.join(tempfile.mkdtemp(), "x.zip")
        make_zip(z, [rec("EX-1", "Debian:13", "libfoo", [{"introduced": "0"}, {"fixed": "2.0-1"}])])
        vulndb.import_zip(z, lambda e: e.startswith("Debian:13"), None)
        for host, tok in (("sbom-a", "a" * 64), ("sbom-b", "b" * 64)):
            state.register_new_agent(host, tok)
            with mock.patch("threading.Thread"):
                r = self.client.post(PATH, json={"hostname": host, "events": [], "packages": PKG}, headers={"Authorization": "Bearer " + tok})
            self.assertEqual(r.status_code, 200)

    def _admin(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def test_the_document_header(self):
        b = sbom.bom()
        self.assertEqual((b["bomFormat"], b["specVersion"], b["version"]), ("CycloneDX", "1.5", 1))
        self.assertTrue(b["serialNumber"].startswith("urn:uuid:"))
        self.assertIn("timestamp", b["metadata"])

    def test_components_are_shared_between_hosts_and_have_a_purl(self):
        b = sbom.bom()
        libs = [c for c in b["components"] if c["type"] == "library"]
        self.assertEqual(len(libs), 2)                                           # two machines, the same two packages
        foo = [c for c in libs if c["name"] == "libfoo1"][0]
        self.assertEqual(foo["purl"], "pkg:deb/debian/libfoo1@1.0-1?arch=amd64&distro=debian-13")
        self.assertEqual(foo["bom-ref"], foo["purl"])

    def test_purl_escapes_the_epoch_and_plus(self):
        bar = [c for c in sbom.bom()["components"] if c["name"] == "bar"][0]
        self.assertIn("bar@1%3A2.0%2Bdfsg-1~b1", bar["purl"])

    def test_machines_are_devices_and_depend_on_their_packages(self):
        b = sbom.bom()
        devices = {c["name"]: c for c in b["components"] if c["type"] == "device"}
        self.assertEqual(set(devices), {"sbom-a", "sbom-b"})
        deps = {d["ref"]: d["dependsOn"] for d in b["dependencies"]}
        self.assertEqual(len(deps[devices["sbom-a"]["bom-ref"]]), 2)

    def test_vulnerabilities_point_at_the_affected_component(self):
        b = sbom.bom()
        v = b["vulnerabilities"]
        self.assertEqual([x["id"] for x in v], ["CVE-2099-0001"])
        self.assertEqual(v[0]["affects"][0]["ref"], "pkg:deb/debian/libfoo1@1.0-1?arch=amd64&distro=debian-13")
        self.assertIn(v[0]["ratings"][0]["severity"], ("critical", "high", "medium", "low", "info", "none", "unknown"))
        self.assertIn("2.0-1", v[0]["recommendation"])

    def test_one_host_only(self):
        b = sbom.bom(hosts=["sbom-a"])
        self.assertEqual([c["name"] for c in b["components"] if c["type"] == "device"], ["sbom-a"])

    def test_an_allow_function_hides_other_machines(self):
        b = sbom.bom(allow=lambda h: h == "sbom-b")
        self.assertEqual([c["name"] for c in b["components"] if c["type"] == "device"], ["sbom-b"])

    def test_endpoint_returns_json_for_an_admin(self):
        r = self.client.get("/api/sbom/cyclonedx", headers=self._admin())
        self.assertEqual(r.status_code, 200)
        self.assertIn("json", r.headers["Content-Type"])
        self.assertEqual(json.loads(r.get_data())["bomFormat"], "CycloneDX")
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))

    def test_endpoint_one_host_and_bad_names(self):
        r = self.client.get("/api/sbom/cyclonedx?host=sbom-a", headers=self._admin())
        self.assertEqual([c["name"] for c in r.get_json()["components"] if c["type"] == "device"], ["sbom-a"])
        self.assertEqual(self.client.get("/api/sbom/cyclonedx?host=../etc", headers=self._admin()).status_code, 400)
        self.assertEqual(self.client.get("/api/sbom/cyclonedx?host=unknown-host", headers=self._admin()).status_code, 404)

    def test_endpoint_needs_a_login(self):
        self.assertIn(self.client.get("/api/sbom/cyclonedx").status_code, (401, 302))


if __name__ == "__main__":
    unittest.main()
