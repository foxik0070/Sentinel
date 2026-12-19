"""Backups from the UI: consistent copy, verification, tamper detection, offline restore, keep, name safety, access."""
import base64
import os
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import backup, config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.dir = tempfile.mkdtemp()
        cls._p = mock.patch.object(config, "BACKUP", {"dir": cls.dir, "keep": 3}, create=True)
        cls._p.start()

    @classmethod
    def tearDownClass(cls):
        cls._p.stop()
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        for n in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, n))


class TestBackup(Base):
    def test_a_backup_verifies_and_holds_the_database(self):
        n = backup.create(include_config=False)
        p = backup.path_of(n)
        self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        v = backup.verify(p)
        self.assertTrue(v["ok"], v); self.assertIn("sentinel_state.db", [f["name"] for f in v["files"]])
        self.assertNotIn("config.yaml", [f["name"] for f in v["files"]])         # secrets stay out by default

    def test_a_changed_member_fails_verification(self):
        p = backup.path_of(backup.create(include_config=False))
        bad = p + ".x"
        with tarfile.open(p) as src, tarfile.open(bad, "w:gz") as dst:
            for m in src.getmembers():
                data = src.extractfile(m).read()
                if m.name == "sentinel_state.db":
                    data = data[:-1] + bytes([data[-1] ^ 1])
                import io
                m.size = len(data); dst.addfile(m, io.BytesIO(data))
        v = backup.verify(bad)
        self.assertFalse(v["ok"]); self.assertIn("checksum", str(v["files"]))

    def test_garbage_is_not_a_backup(self):
        f = os.path.join(self.dir, "x.tar.gz"); open(f, "wb").write(b"nope")
        self.assertFalse(backup.verify(f)["ok"])

    def test_keep_removes_the_oldest(self):
        for i in range(5):
            n = "sentinel_backup_2026010%d_000000.tar.gz" % (i + 1)
            open(os.path.join(self.dir, n), "wb").write(b"x")
        backup.prune()
        self.assertEqual(len(backup.listing()), 3)
        self.assertTrue(backup.listing()[0]["name"].startswith("sentinel_backup_20260105"))

    def test_names_cannot_leave_the_directory(self):
        for bad in ("../etc/passwd", "sentinel_backup_x.tar.gz", "sentinel_backup_20260101_000000.tar.gz/../../x", ""):
            self.assertIsNone(backup.path_of(bad))
            self.assertFalse(backup.delete(bad))

    def test_restore_replaces_the_database_and_keeps_the_old_one(self):
        src = os.path.join(self.dir, "live.db")
        c = sqlite3.connect(src); c.execute("CREATE TABLE t (v)"); c.execute("INSERT INTO t VALUES ('before')"); c.commit(); c.close()
        with mock.patch.object(state, "DB_FILE", src):
            p = backup.path_of(backup.create(include_config=False))
            c = sqlite3.connect(src); c.execute("UPDATE t SET v='after'"); c.commit(); c.close()
            done = backup.restore(p, target_dir=self.dir)
        self.assertEqual(sqlite3.connect(src).execute("SELECT v FROM t").fetchone()[0], "before")
        self.assertTrue(os.path.exists(src + ".pre-restore")); self.assertTrue(done)

    def test_a_backup_that_does_not_verify_is_never_restored(self):
        f = os.path.join(self.dir, "x.tar.gz"); open(f, "wb").write(b"nope")
        with self.assertRaises(ValueError):
            backup.restore(f, target_dir=self.dir)

    def test_schedule_only_when_enabled_and_due(self):
        self.assertIsNone(backup.run_if_due())                                    # not enabled
        with mock.patch.object(config, "BACKUP", {"dir": self.dir, "keep": 3, "enabled": True, "interval_hours": 24}):
            self.assertIsNotNone(backup.run_if_due())
            self.assertIsNone(backup.run_if_due())                                # fresh one exists

    def test_retention_overview_counts_rows(self):
        ov = {r["key"]: r for r in backup.retention_overview()}
        self.assertIn("telemetry", ov); self.assertEqual(ov["telemetry"]["days"], config.DB_RETENTION_DAYS)
        self.assertFalse(ov["root_audit"]["configurable"])


class TestApi(Base):
    def _h(self, u=None, pw=None):
        return {"Authorization": "Basic " + base64.b64encode(f"{u or config.WEB_USER}:{pw or config.WEB_PASS}".encode()).decode()}

    def test_create_list_verify_download_delete_and_audit(self):
        c = self.app.test_client()
        n = c.post("/api/backups", headers=self._h()).get_json()["name"]
        self.assertIn(n, [b["name"] for b in c.get("/api/backups", headers=self._h()).get_json()["backups"]])
        self.assertTrue(c.post(f"/api/backups/{n}/verify", headers=self._h()).get_json()["ok"])
        self.assertEqual(c.get(f"/api/backups/{n}", headers=self._h()).status_code, 200)
        self.assertEqual(c.delete(f"/api/backups/{n}", headers=self._h()).status_code, 200)
        self.assertEqual(c.delete(f"/api/backups/{n}", headers=self._h()).status_code, 404)
        from sentinel import audit
        acts = [x["action"] for x in audit.query(limit=50)[1]]
        for a in ("backup_create", "backup_download", "backup_delete"):
            self.assertIn(a, acts)

    def test_only_superadmin_and_bad_names(self):
        c = self.app.test_client()
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = self._h("viewer", "a-real-viewer-password-1")
            self.assertEqual(c.get("/api/backups", headers=h).status_code, 403)
            self.assertEqual(c.post("/api/backups", headers=h).status_code, 403)
        self.assertEqual(c.get("/api/backups/..%2Fetc%2Fpasswd", headers=self._h()).status_code, 404)


if __name__ == "__main__":
    unittest.main()
