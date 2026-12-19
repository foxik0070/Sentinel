"""Vulnerability data import and matching, on synthetic advisories (no real packages, hosts or advisories)."""
import io
import gzip
import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import state, vulndb  # noqa: E402


def rec(id_, eco, pkg, events, summary="Important: example security update", cves=("CVE-2099-0001",)):
    return {"id": id_, "summary": summary, "published": "2099-01-01T00:00:00Z", "aliases": list(cves),
            "affected": [{"package": {"name": pkg, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def make_zip(path, records):
    with zipfile.ZipFile(path, "w") as z:
        for r in records:
            z.writestr(r["id"] + ".json", json.dumps(r))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._db = state.DB_FILE
        state.DB_FILE = os.path.join(self.tmp, "s.db")

    def tearDown(self):
        state.DB_FILE = self._db

    def load(self, records, prefix):
        z = os.path.join(self.tmp, "x.zip")
        make_zip(z, records)
        return vulndb.import_zip(z, lambda e: e.startswith(prefix), None)


class TestEcosystem(unittest.TestCase):
    def test_mapping(self):
        f = vulndb.ecosystem_for
        self.assertEqual(f("debian", "13"), ("deb", "Debian:13"))
        self.assertEqual(f("ubuntu", "24.04.5"), ("deb", "Ubuntu:24.04:LTS"))
        self.assertEqual(f("rocky", "9.9"), ("rpm", "Rocky Linux:9"))
        self.assertEqual(f("rhel", "8.10"), ("rpm", "Red Hat:enterprise_linux:8::%"))
        self.assertIsNone(f("bazzite", "40"))
        self.assertIsNone(f(None, None))
        self.assertIsNone(f("debian", ""))


class TestImport(Base):
    def test_only_wanted_ecosystems_and_only_advisories_with_a_cve(self):
        a, p = self.load([
            rec("EX-1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),
            rec("EX-2", "Debian:12", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),            # other release
            rec("RHBA-2099:1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}]),      # bug fix advisory
            rec("EX-3", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}], cves=()),    # no CVE
        ], "Debian:13")
        self.assertEqual((a, p), (1, 1))

    def test_reimport_replaces_the_ecosystem(self):
        self.load([rec("EX-1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}])], "Debian:13")
        self.load([rec("EX-9", "Debian:13", "bar", [{"introduced": "0"}, {"fixed": "2"}], cves=("CVE-2099-0009",))], "Debian:13")
        self.assertEqual(vulndb.meta()["advisories"], 1)
        self.assertEqual(vulndb.match([["foo", "1.0-1", "all", "foo", "1.0-1"]], "debian", "13"), [])

    def test_kev_and_epss(self):
        self.assertEqual(vulndb.import_kev(json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2099-0001", "dateAdded": "2099-01-02", "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "x"}]})), 1)
        raw = gzip.compress(b"#model_version:v1,score_date:2099\ncve,epss,percentile\nCVE-2099-0001,0.5,0.9\nCVE-2099-0002,bad,0.1\n")
        self.assertEqual(vulndb.import_epss(raw), 1)
        self.assertEqual(vulndb.meta()["kev"], 1)


class TestMatchDeb(Base):
    def setUp(self):
        super().setUp()
        self.load([rec("EX-1", "Debian:13", "libfoo", [{"introduced": "0"}, {"fixed": "1.2-3+deb13u2"}], cves=("CVE-2099-0001",)),
                   rec("EX-2", "Debian:13", "nofix", [{"introduced": "0"}], cves=("CVE-2099-0002",)),
                   rec("EX-3", "Debian:13", "linux", [{"introduced": "0"}, {"fixed": "6.12.63-1"}], cves=("CVE-2099-0003",))], "Debian:13")
        vulndb.import_kev(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2099-01-02"}]}))

    def m(self, items, kernel=""):
        return {f["cve"]: f for f in vulndb.match(items, "debian", "13", kernel)}

    def test_source_package_is_what_is_matched(self):
        r = self.m([["libfoo1", "1.2-3+deb13u1", "amd64", "libfoo", "1.2-3+deb13u1"]])
        self.assertEqual(r["CVE-2099-0001"]["fixed"], "1.2-3+deb13u2")
        self.assertTrue(r["CVE-2099-0001"]["kev"])
        self.assertEqual(self.m([["libfoo1", "9", "amd64", "libfoo", "1.2-3+deb13u2"]]), {})            # exactly at the fixed version
        self.assertEqual(self.m([["libfoo1", "9", "amd64", "libfoo", "1.2-3+deb13u10"]]), {})           # 10 > 2, not a string compare
        self.assertEqual(self.m([["libfoo", "1.2-3+deb13u1", "amd64", "", ""]])["CVE-2099-0001"]["package"], "libfoo")   # no source: own name

    def test_two_binaries_of_one_source_count_once(self):
        r = vulndb.match([["libfoo1", "1", "a", "libfoo", "1.0"], ["libfoo-dev", "1", "a", "libfoo", "1.0"]], "debian", "13")
        self.assertEqual(len(r), 1)

    def test_no_fix_yet_is_reported_as_such(self):
        self.assertIsNone(self.m([["nofix", "1.0", "a", "nofix", "1.0"]])["CVE-2099-0002"]["fixed"])

    def test_only_the_running_kernel_is_judged_and_headers_never(self):
        items = [["linux-image-6.12.57+deb13-amd64", "6.12.57-1", "amd64", "linux", "6.12.57-1"],
                 ["linux-image-6.12.70+deb13-amd64", "6.12.70-1", "amd64", "linux", "6.12.70-1"],
                 ["linux-headers-6.12.57+deb13-amd64", "6.12.57-1", "amd64", "linux", "6.12.57-1"]]
        self.assertIn("CVE-2099-0003", self.m(items, "6.12.57+deb13-amd64"))               # the running kernel is old
        self.assertNotIn("CVE-2099-0003", self.m(items, "6.12.70+deb13-amd64"))            # the old one is not running
        self.assertEqual(self.m(items[2:], "6.12.57+deb13-amd64"), {})                      # headers are not code that runs

    def test_unsupported_system_matches_nothing(self):
        self.assertEqual(vulndb.match([["libfoo", "1", "a", "libfoo", "1"]], "bazzite", "40"), [])


class TestMatchRpm(Base):
    def setUp(self):
        super().setUp()
        self.load([rec("RHSA-2099:1", "Red Hat:enterprise_linux:9::baseos", "libbar", [{"introduced": "0"}, {"fixed": "0:2.34-28.el9_0"}]),
                   rec("RHSA-2099:2", "Red Hat:enterprise_linux:9::appstream", "libbar", [{"introduced": "0"}, {"fixed": "0:2.34-30.el9_1"}]),
                   rec("RHSA-2099:3", "Red Hat:enterprise_linux:9::baseos", "kernel", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:3b", "Red Hat:enterprise_linux:9::baseos", "kernel-core", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:3c", "Red Hat:enterprise_linux:9::baseos", "kernel-modules", [{"introduced": "0"}, {"fixed": "0:5.14.0-600.el9"}], cves=("CVE-2099-0005",)),
                   rec("RHSA-2099:4", "Red Hat:enterprise_linux:8::baseos", "libbar", [{"introduced": "0"}, {"fixed": "0:9-1.el8"}])], "Red Hat:enterprise_linux")

    def test_fixed_version_has_an_epoch_and_streams_collapse(self):
        r = vulndb.match([["libbar", "2.34-27.el9", "x86_64", "", ""]], "rhel", "9.8")
        self.assertEqual(len(r), 1)                                                         # two streams, one finding
        self.assertEqual(r[0]["fixed"], "0:2.34-30.el9_1")                                  # the newest fix is the one to install
        self.assertEqual(vulndb.match([["libbar", "0:2.34-30.el9_1", "x86_64", "", ""]], "rhel", "9.8"), [])
        self.assertEqual(vulndb.match([["libbar", "2.34-31.el9", "x86_64", "", ""]], "rhel", "9.8"), [])

    def test_other_major_release_is_not_mixed_in(self):
        self.assertEqual(vulndb.match([["libbar", "2.34-50.el9", "x86_64", "", ""]], "rhel", "9.8"), [])    # the el8 fix (9-1) is not applied to el9
        self.assertEqual(len(vulndb.match([["libbar", "1-1.el8", "x86_64", "", ""]], "rhel", "8.10")), 1)

    def test_kernel_family_is_one_finding_and_only_the_running_one(self):
        items = [["kernel-core", "5.14.0-570.el9_6", "x86_64", "", ""], ["kernel-modules", "5.14.0-570.el9_6", "x86_64", "", ""],
                 ["kernel-core", "5.14.0-611.el9_7", "x86_64", "", ""]]
        r = vulndb.match(items, "rhel", "9.8", "5.14.0-570.el9_6.x86_64")
        self.assertEqual([f["package"] for f in r if f["cve"] == "CVE-2099-0005"].__len__(), 1)
        self.assertEqual(vulndb.match(items[2:], "rhel", "9.8", "5.14.0-611.el9_7.x86_64"), [])
        self.assertEqual(vulndb.match([["kernel-headers", "5.14.0-1", "x86_64", "", ""]], "rhel", "9.8", ""), [])


if __name__ == "__main__":
    unittest.main()


class TestCvss(unittest.TestCase):
    def test_scores_of_known_vectors(self):
        f = vulndb.cvss3_score
        self.assertEqual(f("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(f("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"), 5.5)
        self.assertEqual(f("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(f("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertIsNone(f("CVSS:4.0/AV:N/AC:L")); self.assertIsNone(f("junk")); self.assertIsNone(f(None))

    def test_severity_from_cvss_only_when_the_distribution_gives_none(self):
        rec = {"id": "CVE-2099-1", "aliases": ["X"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        self.assertEqual(vulndb._severity(rec), "critical")
        self.assertEqual(vulndb._severity(dict(rec, summary="Moderate: x")), "moderate")           # the distribution wins
        self.assertEqual(vulndb._severity({"id": "CVE-2099-2"}), "")
        deb = {"id": "CVE-2099-3", "aliases": ["X"], "severity": rec["severity"],
               "affected": [{"package": {"name": "p", "ecosystem": "Debian:13"}, "ecosystem_specific": {"urgency": "not yet assigned"},
                             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
        self.assertEqual(vulndb.parse_record(deb, lambda e: True)[1][0][5], "critical")              # Debian has no rating: CVSS decides
        deb["affected"][0]["ecosystem_specific"]["urgency"] = "low"
        self.assertEqual(vulndb.parse_record(deb, lambda e: True)[1][0][5], "low")                   # Debian's own urgency stays


class TestModules(unittest.TestCase):
    def test_module_fix_applies_only_to_a_module_build_of_the_same_series(self):
        f = vulndb._module_applies
        self.assertTrue(f("1.2-3.el9", "0:1.2-8.el9"))                                         # no module: always
        self.assertFalse(f("0.200007-3.el8", "0:0.200007-8.module+el8.10.0+21354+3ad137bb"))     # plain package, module fix
        self.assertTrue(f("18.1.0-1.module+el8.9.0+1+aa", "0:18.2.0-2.module+el8.10.0+2+bb"))   # same series
        self.assertFalse(f("16.20.2-1.module+el8.9.0+1+aa", "0:18.2.0-2.module+el8.10.0+2+bb"))  # another stream
