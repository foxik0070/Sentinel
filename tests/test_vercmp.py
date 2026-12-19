"""Version comparison against vectors from the rpm and dpkg test suites (synthetic package names are not needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel.vercmp import rpmvercmp, rpm_compare, dpkg_compare, split_evr  # noqa: E402

RPMVERCMP = [  # from rpm's tests/rpmvercmp.at
    ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1), ("2.0.1", "2.0.1", 0), ("2.0", "2.0.1", -1),
    ("2.0.1", "2.0", 1), ("2.0.1a", "2.0.1a", 0), ("2.0.1a", "2.0.1", 1), ("2.0.1", "2.0.1a", -1),
    ("5.5p1", "5.5p1", 0), ("5.5p1", "5.5p2", -1), ("5.5p2", "5.5p1", 1), ("5.5p10", "5.5p10", 0),
    ("5.5p1", "5.5p10", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1), ("10.1xyz", "10xyz", 1),
    ("xyz10", "xyz10", 0), ("xyz10", "xyz10.1", -1), ("xyz10.1", "xyz10", 1), ("xyz.4", "xyz.4", 0),
    ("xyz.4", "8", -1), ("8", "xyz.4", 1), ("xyz.4", "2", -1), ("2", "xyz.4", 1), ("5.5p2", "5.6p1", -1),
    ("5.6p1", "5.5p2", 1), ("5.6p1", "6.5p1", -1), ("6.5p1", "5.6p1", 1), ("6.0.rc1", "6.0", 1),
    ("6.0", "6.0.rc1", -1), ("10b2", "10a1", 1), ("10a2", "10b2", -1), ("1.0aa", "1.0aa", 0),
    ("1.0a", "1.0aa", -1), ("1.0aa", "1.0a", 1), ("10.0001", "10.0001", 0), ("10.0001", "10.1", 0),
    ("10.1", "10.0001", 0), ("10.0001", "10.0039", -1), ("10.0039", "10.0001", 1), ("4.999.9", "5.0", -1),
    ("5.0", "4.999.9", 1), ("20101121", "20101121", 0), ("20101121", "20101122", -1), ("20101122", "20101121", 1),
    ("2_0", "2_0", 0), ("2.0", "2_0", 0), ("2_0", "2.0", 0), ("a", "a", 0), ("a+", "a+", 0), ("a+", "a_", 0),
    ("a_", "a+", 0), ("+a", "+a", 0), ("+a", "_a", 0), ("_a", "+a", 0), ("+_", "+_", 0), ("_+", "+_", 0),
    ("_+", "_+", 0), ("+", "_", 0), ("_", "+", 0), ("1.0~rc1", "1.0~rc1", 0), ("1.0~rc1", "1.0", -1),
    ("1.0", "1.0~rc1", 1), ("1.0~rc1", "1.0~rc2", -1), ("1.0~rc2", "1.0~rc1", 1), ("1.0~rc1~git123", "1.0~rc1~git123", 0),
    ("1.0~rc1~git123", "1.0~rc1", -1), ("1.0~rc1", "1.0~rc1~git123", 1), ("1.0^", "1.0^", 0), ("1.0^", "1.0", 1),
    ("1.0", "1.0^", -1), ("1.0^git1", "1.0^git1", 0), ("1.0^git1", "1.0", 1), ("1.0", "1.0^git1", -1),
    ("1.0^git1", "1.0^git2", -1), ("1.0^git2", "1.0^git1", 1), ("1.0^git1", "1.01", -1), ("1.01", "1.0^git1", 1),
    ("1.0^20160101", "1.0^20160101", 0), ("1.0^20160101", "1.0.1", -1), ("1.0.1", "1.0^20160101", 1),
    ("1.0^20160101^git1", "1.0^20160101^git1", 0), ("1.0^20160102", "1.0^20160101^git1", 1),
    ("1.0^20160101^git1", "1.0^20160102", -1), ("1.0~rc1^git1", "1.0~rc1^git1", 0), ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1.0~rc1", "1.0~rc1^git1", -1), ("1.0^git1~pre", "1.0^git1~pre", 0), ("1.0^git1", "1.0^git1~pre", 1),
    ("1.0^git1~pre", "1.0^git1", -1),
]

DPKG = [  # from dpkg's t/test-version-compare and Debian policy examples
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.1", "1.0", 1), ("1.0~rc1", "1.0", -1), ("1.0", "1.0~rc1", 1),
    ("1.0~rc1", "1.0~rc2", -1), ("1.0~~", "1.0~", -1), ("1.0~", "1.0", -1), ("1.0", "1.0+b1", -1),
    ("1:1.0", "2.0", 1), ("2.0", "1:1.0", -1), ("0:1.0", "1.0", 0), ("1.0-1", "1.0-2", -1), ("1.0-10", "1.0-9", 1),
    ("1.0-1", "1.0", 1), ("1.0", "1.0-0", 0), ("1.0a", "1.0", 1), ("1.0", "1.0a", -1), ("1.0a", "1.0b", -1),
    ("1.0+", "1.0", 1), ("1.0.", "1.0", 1), ("1.0-1ubuntu1", "1.0-1", 1), ("1.0-1~bpo1", "1.0-1", -1),
    ("2.36-9+deb12u7", "2.36-9+deb12u10", -1), ("2.36-9+deb12u10", "2.36-9+deb12u7", 1), ("7.88.1-10+deb12u5", "7.88.1-10+deb12u5", 0),
    ("1.2.3-1", "1.2.3-1ubuntu0.1", -1), ("0.9.9", "0.10", -1), ("1.0-1", "1.0-1+b1", -1),
]


class TestRpm(unittest.TestCase):
    def test_rpmvercmp_vectors(self):
        for a, b, want in RPMVERCMP:
            self.assertEqual(rpmvercmp(a, b), want, "%s vs %s" % (a, b))

    def test_full_versions(self):
        c = rpm_compare
        self.assertEqual(c("0:2.34-28.el9_0", "2.34-28.el9_0"), 0)           # the epoch 0 of an advisory is the rpm default
        self.assertEqual(c("2.34-27.el9", "0:2.34-28.el9_0"), -1)
        self.assertEqual(c("2.34-60.el9_6.2", "0:2.34-60.el9_6.1"), 1)
        self.assertEqual(c("1:1.0-1.el9", "9.9-1.el9"), 1)                    # a higher epoch wins whatever the version
        self.assertEqual(c("0.2-1.el9_6", "0.2-1.el9_6.alma.1"), -1)
        self.assertEqual(c("5.14.0-570.el9", "5.14.0-570.12.1.el9_6"), -1)
        self.assertEqual(c("3.0.7-27.el9", "3.0.7-28.el9_4.1"), -1)

    def test_split_evr(self):
        self.assertEqual(split_evr("1:2.4-3.el9"), ("1", "2.4", "3.el9"))
        self.assertEqual(split_evr("(none):2.4-3"), ("0", "2.4", "3"))
        self.assertEqual(split_evr("2.4"), ("0", "2.4", ""))
        self.assertEqual(split_evr(""), ("0", "", ""))

    def test_is_antisymmetric_and_reflexive(self):
        vs = [a for a, _, _ in RPMVERCMP] + [b for _, b, _ in RPMVERCMP]
        for a in vs:
            self.assertEqual(rpmvercmp(a, a), 0)
        for a, b, _ in RPMVERCMP:
            self.assertEqual(rpmvercmp(a, b), -rpmvercmp(b, a), "%s vs %s" % (a, b))


class TestDpkg(unittest.TestCase):
    def test_vectors(self):
        for a, b, want in DPKG:
            self.assertEqual(dpkg_compare(a, b), want, "%s vs %s" % (a, b))
            self.assertEqual(dpkg_compare(b, a), -want, "%s vs %s (reversed)" % (b, a))


if __name__ == "__main__":
    unittest.main()
