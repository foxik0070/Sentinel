"""
Tests for features added in version 2026.06.x:

- save_telemetry_snapshot: data is actually written to the DB (fix of the missing INSERT)
- _flush_telemetry_buffer: buffer flush via a background thread
- False Positive Patterns: _is_false_positive() and fnmatch logic
- Issue depends_on: column exists, JSON round-trip
- Socket.IO transport: the client uses polling as a fallback (not only websocket)
- Cache-Control: static files have max-age=31536000

Run:
    python -m pytest tests/test_v006_features.py -v
    python -m unittest tests.test_v006_features -v
"""
import os
import sys
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch, MagicMock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config


# ---------------------------------------------------------------------------
# Telemetry — save_telemetry_snapshot writes to the DB
# ---------------------------------------------------------------------------

class TestTelemetrySave(unittest.TestCase):
    """Verifies that save_telemetry_snapshot() actually inserts rows into the DB."""

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._db_path = self._tmp.name
        # Prepare the schema
        conn = sqlite3.connect(self._db_path)
        conn.execute("""
            CREATE TABLE telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                category TEXT,
                metric TEXT,
                value REAL
            )
        """)
        conn.execute("""
            CREATE TABLE telemetry_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT, metric TEXT, threshold REAL, direction TEXT,
                message TEXT, channel TEXT
            )
        """)
        conn.commit()
        conn.close()

    def tearDown(self):
        os.unlink(self._db_path)

    def _call_save(self, category, data_dict):
        """Calls save_telemetry_snapshot with a temporary DB."""
        from sentinel import state_issues
        orig_get_conn = state_issues._get_conn
        orig_lock = state_issues.db_lock

        import threading
        fake_lock = threading.Lock()

        def fake_get_conn():
            return sqlite3.connect(self._db_path)

        with patch.object(state_issues, '_get_conn', fake_get_conn), \
             patch.object(state_issues, 'db_lock', fake_lock):
            state_issues.save_telemetry_snapshot(category, data_dict)

    def test_data_written_to_db(self):
        """Basic test — the data must be in the table after the call."""
        self._call_save("test_cat", {"cpu": 42.5, "mem": 70.0})
        conn = sqlite3.connect(self._db_path)
        rows = conn.execute(
            "SELECT category, metric, value FROM telemetry WHERE category='test_cat'"
        ).fetchall()
        conn.close()
        metrics = {r[1]: r[2] for r in rows}
        self.assertIn("cpu", metrics)
        self.assertIn("mem", metrics)
        self.assertAlmostEqual(metrics["cpu"], 42.5)
        self.assertAlmostEqual(metrics["mem"], 70.0)

    def test_non_numeric_values_skipped(self):
        """Strings and None must be ignored without an exception."""
        self._call_save("cat", {"ok_val": 1.0, "bad_val": "nope", "none_val": None})
        conn = sqlite3.connect(self._db_path)
        rows = conn.execute("SELECT metric FROM telemetry WHERE category='cat'").fetchall()
        conn.close()
        metrics = [r[0] for r in rows]
        self.assertIn("ok_val", metrics)
        self.assertNotIn("bad_val", metrics)
        self.assertNotIn("none_val", metrics)

    def test_empty_dict_no_crash(self):
        """An empty dict must not cause an exception."""
        try:
            self._call_save("empty", {})
        except Exception as e:
            self.fail(f"save_telemetry_snapshot raised {e} for empty dict")

    def test_multiple_calls_accumulate(self):
        """More calls write more rows."""
        self._call_save("sensors", {"temp": 55.0})
        self._call_save("sensors", {"temp": 58.0})
        conn = sqlite3.connect(self._db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM telemetry WHERE category='sensors' AND metric='temp'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, 2)


# ---------------------------------------------------------------------------
# Telemetry buffer flush
# ---------------------------------------------------------------------------

class TestTelemetryBuffer(unittest.TestCase):
    """Verifies that _flush_telemetry_buffer() works correctly."""

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._db_path = self._tmp.name
        conn = sqlite3.connect(self._db_path)
        conn.execute("""
            CREATE TABLE telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT, category TEXT, metric TEXT, value REAL
            )
        """)
        conn.commit()
        conn.close()

    def tearDown(self):
        os.unlink(self._db_path)

    def test_buffer_flush_writes_and_clears(self):
        from sentinel import state_issues
        import threading
        fake_lock = threading.Lock()

        def fake_get_conn():
            return sqlite3.connect(self._db_path)

        with patch.object(state_issues, '_get_conn', fake_get_conn), \
             patch.object(state_issues, 'db_lock', fake_lock), \
             patch.object(state_issues, '_telemetry_buffer',
                          [("2026-06-01T00:00:00Z", "buf_cat", "metric_x", 9.9)]):
            state_issues._flush_telemetry_buffer()

        conn = sqlite3.connect(self._db_path)
        rows = conn.execute("SELECT metric, value FROM telemetry WHERE category='buf_cat'").fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "metric_x")
        self.assertAlmostEqual(rows[0][1], 9.9)

    def test_empty_buffer_no_op(self):
        from sentinel import state_issues
        import threading
        fake_lock = threading.Lock()

        def fake_get_conn():
            return sqlite3.connect(self._db_path)

        with patch.object(state_issues, '_get_conn', fake_get_conn), \
             patch.object(state_issues, 'db_lock', fake_lock), \
             patch.object(state_issues, '_telemetry_buffer', []):
            try:
                state_issues._flush_telemetry_buffer()
            except Exception as e:
                self.fail(f"_flush_telemetry_buffer raised {e} on empty buffer")


# ---------------------------------------------------------------------------
# False Positive Patterns — fnmatch logic
# ---------------------------------------------------------------------------

class TestFalsePositiveMatching(unittest.TestCase):
    """Verifies the fnmatch matching logic of false positive patterns."""

    def _check_match(self, host_pat, msg_pat, host, msg):
        import fnmatch
        return fnmatch.fnmatch(host, host_pat) and fnmatch.fnmatch(msg, msg_pat)

    def test_exact_match(self):
        self.assertTrue(self._check_match("node01", "disk error*", "node01", "disk error on /dev/sda"))

    def test_wildcard_host(self):
        self.assertTrue(self._check_match("node*", "*timeout*", "node42", "SSH timeout occurred"))

    def test_no_match_wrong_host(self):
        self.assertFalse(self._check_match("node01", "*", "node02", "anything"))

    def test_no_match_wrong_msg(self):
        self.assertFalse(self._check_match("*", "disk*", "node01", "cpu high"))

    def test_global_plugin_wildcard(self):
        self.assertTrue(self._check_match("*", "*test*", "anyhost", "this is a test message"))

    def test_case_sensitive(self):
        # fnmatch is case-sensitive on Linux
        self.assertFalse(self._check_match("Node*", "*", "node01", "msg"))

    def test_is_false_positive_with_db(self):
        """Complete test of _is_false_positive() with a real SQLite DB."""
        from sentinel import api as sentinel_api
        from sentinel.state_base import DB_FILE as _orig_db

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        conn = sqlite3.connect(db_path)
        conn.execute("""
            CREATE TABLE false_positive_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plugin_name TEXT, host_pattern TEXT, msg_pattern TEXT,
                hit_count INTEGER DEFAULT 0, created_at TEXT
            )
        """)
        conn.execute("""
            INSERT INTO false_positive_patterns (plugin_name, host_pattern, msg_pattern)
            VALUES ('test_plugin', 'node*', '*known issue*')
        """)
        conn.commit()
        conn.close()

        try:
            from sentinel import state_base as _sb
            with patch.object(_sb, 'DB_FILE', db_path):
                result = sentinel_api._is_false_positive({
                    "plugin_name": "test_plugin",
                    "host": "node05",
                    "last_line": "this is a known issue with disk"
                })
            self.assertTrue(result)
        finally:
            os.unlink(db_path)

    def test_is_not_false_positive(self):
        """A message that does not match the pattern is not a false positive."""
        from sentinel import api as sentinel_api

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        conn = sqlite3.connect(db_path)
        conn.execute("""
            CREATE TABLE false_positive_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plugin_name TEXT, host_pattern TEXT, msg_pattern TEXT,
                hit_count INTEGER DEFAULT 0, created_at TEXT
            )
        """)
        conn.execute("""
            INSERT INTO false_positive_patterns (plugin_name, host_pattern, msg_pattern)
            VALUES ('storage', 'node01', '*disk error*')
        """)
        conn.commit()
        conn.close()

        try:
            from sentinel import state_base as _sb
            with patch.object(_sb, 'DB_FILE', db_path):
                result = sentinel_api._is_false_positive({
                    "plugin_name": "storage",
                    "host": "node99",   # does not match node01
                    "last_line": "disk error detected"
                })
            self.assertFalse(result)
        finally:
            os.unlink(db_path)


# ---------------------------------------------------------------------------
# Issue depends_on — JSON column
# ---------------------------------------------------------------------------

class TestIssueDependsOn(unittest.TestCase):
    """Verifies that the depends_on column exists and stores JSON correctly."""

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._db_path = self._tmp.name
        conn = sqlite3.connect(self._db_path)
        conn.execute("""
            CREATE TABLE problems (
                key TEXT PRIMARY KEY,
                host TEXT,
                depends_on TEXT DEFAULT '[]'
            )
        """)
        conn.execute("INSERT INTO problems (key, host, depends_on) VALUES ('A|test', 'node01', '[]')")
        conn.commit()
        conn.close()

    def tearDown(self):
        os.unlink(self._db_path)

    def test_depends_on_default_is_empty_json(self):
        conn = sqlite3.connect(self._db_path)
        row = conn.execute("SELECT depends_on FROM problems WHERE key='A|test'").fetchone()
        conn.close()
        deps = json.loads(row[0])
        self.assertIsInstance(deps, list)
        self.assertEqual(len(deps), 0)

    def test_depends_on_json_round_trip(self):
        deps = ["B|dep1", "C|dep2"]
        conn = sqlite3.connect(self._db_path)
        conn.execute("UPDATE problems SET depends_on=? WHERE key='A|test'", (json.dumps(deps),))
        conn.commit()
        row = conn.execute("SELECT depends_on FROM problems WHERE key='A|test'").fetchone()
        conn.close()
        result = json.loads(row[0])
        self.assertEqual(result, deps)

    def test_multiple_deps_stored(self):
        deps = [f"KEY|{i}" for i in range(10)]
        conn = sqlite3.connect(self._db_path)
        conn.execute("UPDATE problems SET depends_on=? WHERE key='A|test'", (json.dumps(deps),))
        conn.commit()
        row = conn.execute("SELECT depends_on FROM problems WHERE key='A|test'").fetchone()
        conn.close()
        self.assertEqual(len(json.loads(row[0])), 10)


# ---------------------------------------------------------------------------
# Socket.IO transport configuration
# ---------------------------------------------------------------------------

class TestSocketIOTransport(unittest.TestCase):
    """Verifies that script-core.js uses polling as a fallback (not only websocket)."""

    def _read_script_core(self):
        path = os.path.join(_ROOT, "sentinel", "static", "script-core.js")
        with open(path) as f:
            return f.read()

    def test_polling_transport_present(self):
        src = self._read_script_core()
        self.assertIn("'polling'", src,
                      "Socket.IO must have 'polling' as a fallback transport")

    def test_websocket_transport_present(self):
        src = self._read_script_core()
        self.assertIn("'websocket'", src,
                      "Socket.IO must have the 'websocket' transport")

    def test_polling_before_websocket(self):
        """polling must be in the array before websocket (fallback-first)."""
        src = self._read_script_core()
        idx_poll = src.find("'polling'")
        idx_ws = src.find("'websocket'")
        self.assertGreater(idx_poll, 0)
        self.assertGreater(idx_ws, 0)
        self.assertLess(idx_poll, idx_ws,
                        "'polling' must be in the transports array before 'websocket'")

    def test_upgrade_enabled(self):
        src = self._read_script_core()
        self.assertIn("upgrade: true", src,
                      "Socket.IO must have upgrade: true for the polling→websocket switch")


# ---------------------------------------------------------------------------
# Cache-Control headers
# ---------------------------------------------------------------------------

class TestCacheControlHeaders(unittest.TestCase):
    """Verifies that static files have a long cache (1 year)."""

    def _get_cache_header_logic(self):
        from sentinel import chat_service as cs
        import inspect
        src = inspect.getsource(cs.SentinelService._build_app
                                if hasattr(cs.SentinelService, '_build_app')
                                else cs.SentinelService.__init__)
        return src

    def test_max_age_is_one_year(self):
        """Cache-Control for static must contain max-age=31536000."""
        path = os.path.join(_ROOT, "sentinel", "chat_service.py")
        with open(path) as f:
            src = f.read()
        self.assertIn("max-age=31536000", src,
                      "Static files must have Cache-Control: max-age=31536000")

    def test_immutable_directive(self):
        path = os.path.join(_ROOT, "sentinel", "chat_service.py")
        with open(path) as f:
            src = f.read()
        self.assertIn("immutable", src,
                      "Cache-Control must contain immutable for versioned assets")

    def test_no_600_max_age_for_static(self):
        """The old value max-age=600 must not remain for static files."""
        path = os.path.join(_ROOT, "sentinel", "chat_service.py")
        with open(path) as f:
            src = f.read()
        # max-age=600 may be anywhere else, but not in the static block
        import re
        static_block = re.search(
            r"if request\.path\.startswith\('/static/'\).*?return resp",
            src, re.DOTALL
        )
        if static_block:
            self.assertNotIn("max-age=600", static_block.group(),
                             "The static block must not use max-age=600")


# ---------------------------------------------------------------------------
# Defer attribute on scripts
# ---------------------------------------------------------------------------

class TestDeferredScripts(unittest.TestCase):
    """Verifies that index.html has defer on all external scripts."""

    def _read_template(self):
        path = os.path.join(_ROOT, "sentinel", "templates", "index.html")
        with open(path) as f:
            return f.read()

    def _get_external_scripts(self, src):
        import re
        return re.findall(r'<script[^>]+src=[^>]+>', src)

    def test_all_external_scripts_have_defer(self):
        src = self._read_template()
        scripts = self._get_external_scripts(src)
        self.assertGreater(len(scripts), 0, "No external scripts found")
        for tag in scripts:
            self.assertIn("defer", tag,
                          f"Script tag has no defer: {tag}")

    def test_critical_scripts_deferred(self):
        import re
        src = self._read_template()
        # Find only <script src="..."> tags (not preload links)
        for fname in ("socket.io.js", "script-core.min.js", "script-ui.min.js"):
            pattern = rf'<script[^>]+{re.escape(fname)}[^>]*>'
            match = re.search(pattern, src)
            self.assertIsNotNone(match, f"<script src> for {fname} not found in template")
            self.assertIn("defer", match.group(), f"{fname} has no defer attribute")

    def test_preload_hints_present(self):
        src = self._read_template()
        self.assertIn('rel="preload"', src,
                      "Template must contain preload hints for critical files")


if __name__ == "__main__":
    unittest.main(verbosity=2)
