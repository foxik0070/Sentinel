"""Watched paths, credentials and records in the API audit.

Mainly verifies what would break silently: that nothing is evaluated unless
enabled, that comparison is exact (not by substring), that the credential
is never stored, and that the caller cannot tell the difference from an ordinary response.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import api_guard, state_audit, state_base  # noqa: E402

_sqlite = state_base.sqlite3


def _cfg(**kw):
    watch = {"enabled": True, "paths": [], "link_paths": [], "credentials": [],
         "records": []}
    watch.update(kw)
    return mock.patch.object(api_guard.config, "API_WATCH", watch, create=True)


class TestDefaultState(unittest.TestCase):
    def test_disabled_evaluates_nothing(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False, "paths": ["/x"]}, create=True):
            self.assertFalse(api_guard.is_enabled())
            self.assertIsNone(api_guard.match_path("/x"))

    def test_missing_config_does_not_crash(self):
        """Without config the generated values are used; nothing crashes."""
        with mock.patch.object(api_guard.config, "API_WATCH", None, create=True), \
             mock.patch("sentinel.state.get_setting", lambda k, d=None: None), \
             mock.patch("sentinel.state.set_setting", lambda k, v: None):
            api_guard._generated = None
            self.assertTrue(api_guard.is_enabled())
            self.assertIsNone(api_guard.match_path("/certainly/nothing/like/this"))
            self.assertFalse(api_guard.is_watched_credential("x"))
        api_guard._generated = None

    def test_no_values_in_code(self):
        """The repository must not contain any concrete value.

        The default lists are empty; whatever is not set, the installation
        generates itself, so the values differ for each one.
        """
        cfg = open(os.path.join(_ROOT, "sentinel", "config.py"),
                   encoding="utf-8").read()
        i = cfg.index("API_WATCH: dict")
        chunk = cfg[i:i + 220]
        self.assertIn('"paths": []', chunk)
        self.assertIn('"credentials": []', chunk)
        self.assertIn('"records": []', chunk)

    def test_default_state_is_enabled(self):
        """Values can generate themselves, so it works even without config."""
        with mock.patch.object(api_guard.config, "API_WATCH", {}, create=True):
            self.assertTrue(api_guard.is_enabled())
        with mock.patch.object(api_guard.config, "API_WATCH", None, create=True):
            self.assertTrue(api_guard.is_enabled())


class TestPaths(unittest.TestCase):
    def test_exact_match(self):
        with _cfg(paths=["/api/x/y"]):
            self.assertEqual(api_guard.match_path("/api/x/y"), ("cesta", "/api/x/y"))

    def test_trailing_slash_ok(self):
        with _cfg(paths=["/api/x/y"]):
            self.assertIsNotNone(api_guard.match_path("/api/x/y/"))

    def test_without_leading_slash_in_config(self):
        with _cfg(paths=["api/x"]):
            self.assertIsNotNone(api_guard.match_path("/api/x"))

    def test_similar_path_does_not_match(self):
        """The comparison must be exact, otherwise it reports mistakes."""
        with _cfg(paths=["/api/x"]):
            self.assertIsNone(api_guard.match_path("/api/xy"))
            self.assertIsNone(api_guard.match_path("/api/x/more"))

    def test_query_in_url_ok(self):
        with _cfg(paths=["/api/x"]):
            self.assertIsNotNone(api_guard.match_path("/api/x?a=1"))

    def test_link_path_has_own_kind(self):
        with _cfg(link_paths=["/hook/abc"]):
            self.assertEqual(api_guard.match_path("/hook/abc")[0], "odkaz")


class TestRecords(unittest.TestCase):
    def test_record_in_path(self):
        with _cfg(records=["cn999"]):
            self.assertEqual(api_guard.match_path("/api/agents/cn999"), ("zaznam", "cn999"))

    def test_record_does_not_match_substring(self):
        """`cn1` must not match `cn11` — otherwise the trap reports mistakes."""
        with _cfg(records=["cn1"]):
            self.assertIsNone(api_guard.match_path("/api/agents/cn11"))
            self.assertIsNotNone(api_guard.match_path("/api/agents/cn1"))

    def test_hidden_from_listing(self):
        items = [{"hostname": "a"}, {"hostname": "hidden"}, {"hostname": "b"}]
        with _cfg(records=["hidden"]):
            result = api_guard.hide_watched_records(items)
        self.assertEqual([p["hostname"] for p in result], ["a", "b"])

    def test_hiding_disabled_changes_nothing(self):
        items = [{"hostname": "hidden"}]
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False, "records": ["hidden"]}, create=True):
            self.assertEqual(api_guard.hide_watched_records(items), items)


class TestCredentials(unittest.TestCase):
    def test_credential_match(self):
        with _cfg(credentials=["secret-cred"]):
            self.assertTrue(api_guard.is_watched_credential("secret-cred"))
            self.assertFalse(api_guard.is_watched_credential("other"))

    def test_compared_via_hash(self):
        """The value should not sit in memory in plaintext longer than necessary."""
        import inspect
        src = inspect.getsource(api_guard.is_watched_credential)
        self.assertIn("_fingerprint", src)

    def test_empty_credential(self):
        with _cfg(credentials=["x"]):
            self.assertFalse(api_guard.is_watched_credential(""))
            self.assertFalse(api_guard.is_watched_credential(None))


class TestAudit(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = _sqlite.connect(self.db)
        conn.execute("""CREATE TABLE api_audit
                        (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
                         method TEXT, path TEXT, status INTEGER, ip TEXT,
                         username TEXT, key_ref TEXT, user_agent TEXT, ms INTEGER)""")
        conn.commit()
        conn.close()
        self._orig = state_audit._get_conn
        state_audit._get_conn = lambda: _sqlite.connect(self.db)

    def tearDown(self):
        state_audit._get_conn = self._orig
        try:
            os.unlink(self.db)
        except OSError:
            pass

    def test_write_and_read(self):
        state_audit.log_api_call("GET", "/api/x", 200, ip="192.0.2.1",
                                 username="u", key_ref="abc", ms=12)
        rows = state_audit.recent_calls()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["path"], "/api/x")
        self.assertEqual(rows[0]["status"], 200)

    def test_key_reference_is_not_the_key(self):
        """A credential should not sit in more places than necessary."""
        key = "very-secret-key"
        ref = state_audit.key_reference(key)
        self.assertNotIn(key, ref)
        self.assertEqual(len(ref), 12)
        self.assertEqual(ref, state_audit.key_reference(key))

    def test_reference_of_empty_key(self):
        self.assertEqual(state_audit.key_reference(""), "")
        self.assertEqual(state_audit.key_reference(None), "")

    def test_write_failure_does_not_crash(self):
        """An audit failure must not cause a response error."""
        state_audit._get_conn = lambda: (_ for _ in ()).throw(RuntimeError("db"))
        state_audit.log_api_call("GET", "/api/x", 200)

    def test_errors_only(self):
        state_audit.log_api_call("GET", "/api/ok", 200)
        state_audit.log_api_call("GET", "/api/ne", 401)
        self.assertEqual(len(state_audit.recent_calls(errors_only=True)), 1)

    def test_filter_by_address(self):
        state_audit.log_api_call("GET", "/a", 200, ip="192.0.2.1")
        state_audit.log_api_call("GET", "/b", 200, ip="192.0.2.2")
        self.assertEqual(len(state_audit.recent_calls(ip="192.0.2.1")), 1)

    def test_suspicious_rejected_authentication(self):
        for _ in range(12):
            state_audit.log_api_call("GET", "/api/x", 401, ip="192.0.2.5")
        with mock.patch.object(state_audit.config, "API_AUDIT_AUTH_FAILS", 10,
                               create=True):
            v = state_audit.suspicious_calls(hours=1)
        self.assertTrue(any(x["ip"] == "192.0.2.5" for x in v["odmitnuta_autentizace"]))

    def test_suspicious_path_guessing(self):
        for i in range(25):
            state_audit.log_api_call("GET", "/api/missing%d" % i, 404, ip="192.0.2.6")
        with mock.patch.object(state_audit.config, "API_AUDIT_PROBE_PATHS", 20,
                               create=True):
            v = state_audit.suspicious_calls(hours=1)
        self.assertTrue(any(x["ip"] == "192.0.2.6" for x in v["hadani_cest"]))

    def test_suspicious_nothing_under_normal_traffic(self):
        state_audit.log_api_call("GET", "/api/x", 200, ip="192.0.2.7")
        v = state_audit.suspicious_calls(hours=1)
        self.assertEqual(v["odmitnuta_autentizace"], [])
        self.assertEqual(v["hadani_cest"], [])


class TestRecording(unittest.TestCase):
    def test_creates_incident_with_highest_severity(self):
        created = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: created.append((k, d))), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.record_event("cesta", what="/api/x", ip="192.0.2.9")
        self.assertEqual(len(created), 1)
        key, data = created[0]
        self.assertEqual(data["db_severity"], "critical")
        self.assertEqual(data["channel_type"], "security")
        self.assertIn("192.0.2.9", key)

    def test_key_is_per_kind_and_address_not_path(self):
        """Repeated probing from one address is one event."""
        created = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: created.append(k)), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.record_event("cesta", what="/api/a", ip="192.0.2.9")
            api_guard.record_event("cesta", what="/api/b", ip="192.0.2.9")
        self.assertEqual(created[0], created[1])

    def test_unknown_kind_does_not_crash(self):
        with mock.patch("sentinel.state.save_problem"), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.record_event("made_up", ip="192.0.2.9")

    def test_message_does_not_contain_credential(self):
        """The credential used must not leak into notifications."""
        created = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: created.append(d)), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.record_event("udaj", ip="192.0.2.9", key_ref="abc123")
        self.assertIn("abc123", created[0]["last_line"])
        self.assertNotIn("Bearer", created[0]["last_line"])


if __name__ == "__main__":
    unittest.main()


class TestWiring(unittest.TestCase):
    """The mechanism is useless if it is not in request handling."""

    def setUp(self):
        self.src = "\n".join(open(_p, encoding="utf-8").read() for _p in sorted(__import__("glob").glob(os.path.join(_ROOT, "sentinel", "chat_*.py"))))

    def test_evaluated_before_authentication(self):
        """Otherwise access without login would not be recorded."""
        self.assertIn("before_request", self.src)
        chunk = self.src[self.src.index("def _api_audit_start"):]
        chunk = chunk[:chunk.index("def _api_audit_end")]
        self.assertIn("api_guard", chunk)
        self.assertIn("match_path", chunk)

    def test_response_is_indistinguishable(self):
        """The caller must not be able to tell that something was recorded."""
        chunk = self.src[self.src.index("def _api_audit_start"):]
        chunk = chunk[:chunk.index("def _api_audit_end")]
        self.assertIn("abort(404)", chunk)

    def test_exception_in_mechanism_does_not_break_request(self):
        chunk = self.src[self.src.index("def _api_audit_start"):]
        chunk = chunk[:chunk.index("def _api_audit_end")]
        self.assertIn("except Exception", chunk)
        # The 404 error, however, MUST be let through, otherwise that except would swallow it.
        self.assertIn("HTTPException", chunk)

    def test_audit_does_not_log_static_files(self):
        """Otherwise images and scripts would drown the audit."""
        chunk = self.src[self.src.index("def _api_audit_end"):]
        chunk = chunk[:chunk.index("def _add_security_headers")]
        self.assertIn("/static/", chunk)
        self.assertIn("/api/", chunk)

    def test_address_taken_from_header_behind_proxy(self):
        """Without it everything would look like localhost."""
        self.assertIn("X-Forwarded-For", self.src)

    def test_watched_credential_is_wired_into_authentication(self):
        auth = open(os.path.join(_ROOT, "sentinel", "auth.py"),
                    encoding="utf-8").read()
        self.assertIn("is_watched_credential", auth)
        chunk = auth[auth.index("is_watched_credential"):]
        chunk = chunk[:chunk.index("verify_api_key")]
        # Must not let it through.
        self.assertIn("authenticate()", chunk)

    def test_key_reference_is_written_instead_of_key(self):
        auth = open(os.path.join(_ROOT, "sentinel", "auth.py"),
                    encoding="utf-8").read()
        self.assertIn("key_reference", auth)


class TestGeneration(unittest.TestCase):
    """Whatever is not in the config, the installation generates itself."""

    def setUp(self):
        api_guard._generated = None
        self.stored = {}
        self.p1 = mock.patch("sentinel.state.get_setting",
                             lambda k, d=None: self.stored.get(k))
        self.p2 = mock.patch("sentinel.state.set_setting",
                             lambda k, v: self.stored.__setitem__(k, v))
        self.p1.start()
        self.p2.start()
        self.addCleanup(self.p1.stop)
        self.addCleanup(self.p2.stop)
        self.addCleanup(lambda: setattr(api_guard, "_generated", None))

    def _empty_config(self):
        return mock.patch.object(api_guard.config, "API_WATCH",
                                 {"enabled": True}, create=True)

    def test_generates_and_stores(self):
        with self._empty_config():
            c = api_guard._cfg()
        self.assertEqual(len(c["paths"]), api_guard._PATH_COUNT)
        self.assertTrue(c["credentials"][0])
        self.assertTrue(c["records"][0])
        self.assertIn(api_guard._STORAGE_KEY, self.stored)

    def test_values_are_stable_across_restart(self):
        """Otherwise nothing from before a restart would apply after it."""
        with self._empty_config():
            a = api_guard._cfg()
            api_guard._generated = None
            b = api_guard._cfg()
        self.assertEqual(a["paths"], b["paths"])
        self.assertEqual(a["credentials"], b["credentials"])

    def test_two_installations_have_different_values(self):
        """The values must not be derivable from the code."""
        a = api_guard._generate()
        b = api_guard._generate()
        self.assertNotEqual(a["credentials"], b["credentials"])
        self.assertNotEqual(a["records"], b["records"])

    def test_secure_generator_is_used(self):
        import inspect
        src = inspect.getsource(api_guard._generate)
        self.assertIn("secrets", src)
        self.assertNotIn("random.", src)

    def test_config_takes_precedence(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": True, "paths": ["/my/own"]},
                               create=True):
            c = api_guard._cfg()
        self.assertEqual(c["paths"], ["/my/own"])
        # Whatever is not in the config is filled in.
        self.assertTrue(c["credentials"])

    def test_disabled_does_not_generate(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False}, create=True):
            api_guard._cfg()
        self.assertNotIn(api_guard._STORAGE_KEY, self.stored)

    def test_store_failure_does_not_crash(self):
        """Without storing, the values would change on every restart."""
        with mock.patch("sentinel.state.set_setting",
                        side_effect=RuntimeError("db")), \
             self._empty_config():
            api_guard._generated = None
            c = api_guard._cfg()
        self.assertEqual(c["paths"], [])

    def test_generated_path_is_recognised(self):
        with self._empty_config():
            c = api_guard._cfg()
            match = api_guard.match_path(c["paths"][0])
        self.assertEqual(match[0], "cesta")

    def test_generated_credential_is_recognised(self):
        with self._empty_config():
            c = api_guard._cfg()
            self.assertTrue(api_guard.is_watched_credential(c["credentials"][0]))
            self.assertFalse(api_guard.is_watched_credential("other-cred"))

    def test_generated_record_does_not_collide(self):
        """The random part prevents the trap from hitting a real node."""
        record = api_guard._generate()["records"][0]
        self.assertRegex(record, r"^node-[0-9a-f]{8}$")


class TestLocalAccess(unittest.TestCase):
    """Access from the host itself is recorded but does not create a finding.

    A report "from: 127.0.0.1" points at nobody and the host's own traffic would
    ring all the time. The record stays, though, so that poking around from inside
    the host leaves a trace.
    """

    def test_local_address_recognition(self):
        for a in ('127.0.0.1', '127.1.2.3', '::1', 'localhost', '[::1]'):
            self.assertTrue(api_guard._is_local(a), a)
        for a in ('10.0.0.1', '192.0.2.5', '', None, '8.8.8.8', '127a.0.0.1'):
            self.assertFalse(api_guard._is_local(a), repr(a))

    def test_local_creates_no_finding_but_is_recorded(self):
        created, events = [], []
        with mock.patch.object(api_guard, 'is_enabled', return_value=True), \
             mock.patch.object(api_guard, '_cfg', return_value={}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: created.append(k)), \
             mock.patch('sentinel.state.log_security_event',
                        side_effect=lambda *a, **kw: events.append(a)):
            api_guard.record_event('cesta', what='/x', ip='127.0.0.1')
        self.assertEqual(created, [], 'no finding may come from a local address')
        self.assertEqual(len(events), 1, 'the record must remain')

    def test_foreign_address_creates_finding(self):
        created = []
        with mock.patch.object(api_guard, 'is_enabled', return_value=True), \
             mock.patch.object(api_guard, '_cfg', return_value={}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: created.append(k)), \
             mock.patch('sentinel.state.log_security_event'):
            api_guard.record_event('cesta', what='/x', ip='192.0.2.66')
        self.assertEqual(len(created), 1)

    def test_can_be_enabled_for_local_too(self):
        created = []
        with mock.patch.object(api_guard, 'is_enabled', return_value=True), \
             mock.patch.object(api_guard, '_cfg',
                               return_value={'alert_loopback': True}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: created.append(k)), \
             mock.patch('sentinel.state.log_security_event'):
            api_guard.record_event('cesta', what='/x', ip='127.0.0.1')
        self.assertEqual(len(created), 1)
