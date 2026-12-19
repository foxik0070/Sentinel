"""Importing the module must not require a writable database directory.

`_ensure_keeper()` is called when `sentinel.state_base` is imported. It holds one
persistent DB connection so that no per-request close() is the last one and triggers
a WAL checkpoint that freezes the whole process (v2026.09.001). But the call was not
guarded, so wherever the DB directory was not writable, the IMPORT itself failed — in CI
every test then ended with a collection error because `sentinel.state` could not be loaded.
CI was red for this reason since 2026-09-08.
"""
import os
import subprocess
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _import_with_db_dir(db_dir):
    """Imports sentinel.state in a clean process with the given SENTINEL_DB_DIR."""
    env = dict(os.environ, SENTINEL_DB_DIR=db_dir, PYTHONPATH=_ROOT)
    return subprocess.run(
        [sys.executable, "-c", "from sentinel import state; print('OK')"],
        capture_output=True, text=True, timeout=120, env=env, cwd=_ROOT)


class TestImportWithoutWritableDb(unittest.TestCase):
    def test_import_survives_unwritable_db_dir(self):
        r = _import_with_db_dir("/proc/cannot-create")
        self.assertIn("OK", r.stdout, f"import failed:\n{r.stderr[-800:]}")
        self.assertEqual(r.returncode, 0)

    def test_import_works_with_writable_db_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            r = _import_with_db_dir(tmp)
            self.assertEqual(r.returncode, 0, r.stderr[-800:])
            self.assertTrue(os.path.exists(os.path.join(tmp, "sentinel_state.db")),
                            "with a writable path the DB must be created")

    def test_import_survives_when_sqlite_cannot_open(self):
        # The exact CI situation: neither /var/lib/sentinel nor the fallback LOG_DIR
        # is writable. On a development machine the fallback path exists,
        # so the failure is simulated at the sqlite3.connect level.
        code = (
            "import sqlite3\n"
            "def boom(*a, **k): raise sqlite3.OperationalError('unable to open database file')\n"
            "sqlite3.connect = boom\n"
            "from sentinel import state_base as sb\n"
            "print('KEEPER', sb._keeper_conn)\n"
        )
        env = dict(os.environ, PYTHONPATH=_ROOT)
        r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=120, env=env, cwd=_ROOT)
        self.assertEqual(r.returncode, 0,
                         f"import failed, although it should survive a keeper failure:\n{r.stderr[-800:]}")
        self.assertIn("KEEPER None", r.stdout)

    def test_keeper_is_established_when_possible(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, SENTINEL_DB_DIR=tmp, PYTHONPATH=_ROOT)
            r = subprocess.run(
                [sys.executable, "-c",
                 "from sentinel import state_base as sb; print('KEEPER', sb._keeper_conn is not None)"],
                capture_output=True, text=True, timeout=120, env=env, cwd=_ROOT)
            self.assertIn("KEEPER True", r.stdout, r.stderr[-800:])


if __name__ == "__main__":
    unittest.main()
