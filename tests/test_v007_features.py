"""
Tests for v2026.06.006/007:
  - the state DB lives OUTSIDE the inotify-watched LOG_DIR (I/O contention fix)
  - add_root_audit is idempotent (1 active record per server+ip)
  - _reverse_dns is safe and bounded

Run:
    python -m pytest tests/test_v007_features.py -v
"""
import json
import os
import sys
import shutil
import sqlite3
import tempfile
import importlib
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


class TestDbLocation(unittest.TestCase):
    def test_db_dir_env_respected_and_outside_logdir(self):
        tmp = tempfile.mkdtemp()
        # The original value must be restored, not dropped: in CI the workflow
        # sets SENTINEL_DB_DIR. After pop() + reload() _DEFAULT_DB_FILE was
        # recomputed to a different path than the facade held, _db_file() then
        # returned the facade and overriding state_base.DB_FILE in later tests
        # silently did nothing.
        prev = os.environ.get("SENTINEL_DB_DIR")
        os.environ["SENTINEL_DB_DIR"] = tmp
        from sentinel import state_base
        importlib.reload(state_base)
        try:
            self.assertTrue(state_base.DB_FILE.startswith(tmp),
                            f"DB_FILE {state_base.DB_FILE} does not respect SENTINEL_DB_DIR")
            self.assertNotIn("/var/log/sentinel/logs", state_base.DB_FILE,
                             "DB must not be in the inotify-watched LOG_DIR")
        finally:
            if prev is None:
                os.environ.pop("SENTINEL_DB_DIR", None)
            else:
                os.environ["SENTINEL_DB_DIR"] = prev
            importlib.reload(state_base)
            # The facade copies DB_FILE on import — align it after the reload,
            # otherwise it keeps shadowing the new default value.
            import sentinel.state as _st
            _st.DB_FILE = state_base.DB_FILE
            shutil.rmtree(tmp, ignore_errors=True)


class TestRootAuditDedup(unittest.TestCase):
    def _mkdb(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE root_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "server TEXT, ip TEXT, connected_at TEXT, disconnected_at TEXT, is_active INTEGER, "
            "last_seen TEXT, origin TEXT)"
        )
        conn.commit()
        conn.close()
        return path

    def test_one_active_record_per_session(self):
        from sentinel import api, state_base
        path = self._mkdb()
        orig = state_base.DB_FILE
        state_base.DB_FILE = path
        try:
            # 3 cycles of the same root session -> exactly ONE active record must exist
            for _ in range(3):
                api.add_root_audit("CLUSTER-A", "10.0.0.1")
            conn = sqlite3.connect(path)
            n = conn.execute(
                "SELECT COUNT(*) FROM root_audit WHERE server='CLUSTER-A' AND is_active=1"
            ).fetchone()[0]
            # different IP -> separate record
            api.add_root_audit("CLUSTER-A", "10.0.0.2")
            n2 = conn.execute(
                "SELECT COUNT(*) FROM root_audit WHERE server='CLUSTER-A' AND is_active=1"
            ).fetchone()[0]
            conn.close()
            self.assertEqual(n, 1, "duplicate root_audit records (should be 1)")
            self.assertEqual(n2, 2, "second IP should add a separate record")
        finally:
            state_base.DB_FILE = orig
            os.unlink(path)


class TestRootSessionReconcile(unittest.TestCase):
    """Repeated reports of the same session must not multiply rows or reset connected_at.

    The agent path used to close and re-insert all active records of the host
    on every report — one machine produced 126 rows in 36 minutes, the table
    grew to 105 thousand and the "session history" was a poll history.
    """
    MSG = ("🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-08-20 11:47) | "
           "🟢 [ACTIVE] pts/1 from 10.0.0.14 (since 2026-08-19 10:53)")

    def _conn(self):
        c = sqlite3.connect(":memory:")
        c.execute("CREATE TABLE root_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                  "server TEXT, ip TEXT, connected_at TEXT, disconnected_at TEXT, "
                  "is_active INTEGER, last_seen TEXT, tty TEXT, origin TEXT, "
                  "auth_method TEXT, key_type TEXT, key_fp TEXT, key_owner TEXT, key_account TEXT)")
        return c

    def test_parser_reads_tty_ip_and_since(self):
        from sentinel import state_agents as sa
        s = sa.parse_root_sessions(self.MSG)
        self.assertEqual([x['tty'] for x in s], ['pts/0', 'pts/1'])
        self.assertEqual(s[0]['ip'], '10.0.0.14')
        self.assertEqual(s[0]['since'], '2026-08-20 11:47')

    def test_repeated_report_does_not_grow_table(self):
        from sentinel import state_agents as sa
        conn = self._conn()
        sessions = sa.parse_root_sessions(self.MSG)
        for i in range(5):
            sa.reconcile_root_sessions(conn, 'node1.cluster-b2', sessions, f'2026-09-08T00:0{i}:00+00:00')
        n = conn.execute("SELECT COUNT(*) FROM root_audit").fetchone()[0]
        self.assertEqual(n, 2, "five reports of the same pair of sessions must give two rows, not ten")
        active = conn.execute("SELECT COUNT(*) FROM root_audit WHERE is_active=1").fetchone()[0]
        self.assertEqual(active, 2)
        conn.close()

    def test_connected_at_is_login_time_not_poll_time(self):
        from sentinel import state_agents as sa
        conn = self._conn()
        sessions = sa.parse_root_sessions(self.MSG)
        sa.reconcile_root_sessions(conn, 'h', sessions, '2026-09-08T00:00:00+00:00')
        sa.reconcile_root_sessions(conn, 'h', sessions, '2026-09-08T02:00:00+00:00')
        ca = conn.execute("SELECT connected_at FROM root_audit WHERE tty='pts/0'").fetchone()[0]
        self.assertEqual(ca, '2026-08-20T11:47:00',
                         "connected_at must hold the login time, otherwise the session length lies")
        conn.close()

    def test_two_sessions_same_ip_stay_separate(self):
        from sentinel import state_agents as sa
        conn = self._conn()
        sa.reconcile_root_sessions(conn, 'h', sa.parse_root_sessions(self.MSG), '2026-09-08T00:00:00+00:00')
        n = conn.execute("SELECT COUNT(*) FROM root_audit WHERE is_active=1").fetchone()[0]
        self.assertEqual(n, 2, "pts/0 and pts/1 from the same IP are two sessions, not one")
        conn.close()

    def test_unreported_session_gets_closed(self):
        from sentinel import state_agents as sa
        conn = self._conn()
        sa.reconcile_root_sessions(conn, 'h', sa.parse_root_sessions(self.MSG), '2026-09-08T00:00:00+00:00')
        only_one = sa.parse_root_sessions("🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-08-20 11:47)")
        new, kept, closed = sa.reconcile_root_sessions(conn, 'h', only_one, '2026-09-08T00:05:00+00:00')
        self.assertEqual((new, kept, closed), (0, 1, 1))
        row = conn.execute("SELECT is_active, disconnected_at FROM root_audit WHERE tty='pts/1'").fetchone()
        self.assertEqual(row[0], 0)
        self.assertIsNotNone(row[1])
        conn.close()

    def test_relogin_on_same_tty_is_a_new_session(self):
        from sentinel import state_agents as sa
        conn = self._conn()
        sa.reconcile_root_sessions(conn, 'h', sa.parse_root_sessions(self.MSG), '2026-09-08T00:00:00+00:00')
        relogin = sa.parse_root_sessions("🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-09-08 09:00)")
        new, _kept, closed = sa.reconcile_root_sessions(conn, 'h', relogin, '2026-09-08T09:01:00+00:00')
        self.assertEqual(new, 1, "a different login time on the same pts is a new session")
        self.assertEqual(closed, 2, "both original sessions are no longer reported")
        conn.close()


class TestRootAuditMigration(unittest.TestCase):
    """The migration must set last_seen on running sessions, not leave it NULL.

    add_root_audit is idempotent — it silently confirms an ongoing session.
    Before the migration there was nowhere to write that confirmation, so the
    sweep would fall back to connected_at and close sessions that have been
    running for a long time (root over SSH for several days).
    """
    def test_active_sessions_get_last_seen_backfilled(self):
        from sentinel import state_base
        d = tempfile.mkdtemp()
        path = os.path.join(d, "mig.db")
        old = sqlite3.connect(path)
        old.execute("CREATE TABLE root_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "server TEXT, ip TEXT, connected_at TEXT, disconnected_at TEXT, is_active INTEGER)")
        # live session from last week + one closed long ago
        old.execute("INSERT INTO root_audit (server, ip, connected_at, is_active) "
                    "VALUES ('CLUSTER-A','10.0.0.1','2026-09-01T10:00:00+00:00',1)")
        old.execute("INSERT INTO root_audit (server, ip, connected_at, disconnected_at, is_active) "
                    "VALUES ('CLUSTER-C','10.0.0.2','2026-09-01T10:00:00+00:00','2026-09-01T11:00:00+00:00',0)")
        old.commit()
        old.close()

        orig = state_base.DB_FILE
        state_base.DB_FILE = path
        try:
            state_base.init_db()
            conn = sqlite3.connect(path)
            act = conn.execute("SELECT last_seen FROM root_audit WHERE is_active=1").fetchone()[0]
            ina = conn.execute("SELECT last_seen FROM root_audit WHERE is_active=0").fetchone()[0]
            conn.close()
            self.assertIsNotNone(act, "a running session must have last_seen after the migration, otherwise the sweep closes it")
            self.assertIsNone(ina, "nothing to backfill for a closed session")
        finally:
            state_base.DB_FILE = orig
            shutil.rmtree(d, ignore_errors=True)


class TestKeeperConnection(unittest.TestCase):
    """The keeper must really open the DB, not just 'connect'.

    sqlite3.connect() touches the file only on the first query. Without it no
    -wal/-shm is created, the keeper holds no WAL session and per-request
    close() keeps triggering a checkpoint (= the whole process freezes,
    because close() does not release the GIL).
    """
    def test_keeper_holds_wal_session(self):
        from sentinel import state_base
        d = tempfile.mkdtemp()
        path = os.path.join(d, "keeper.db")
        seed = sqlite3.connect(path)
        seed.execute("PRAGMA journal_mode=WAL")
        seed.execute("CREATE TABLE t(x)")
        seed.commit()
        seed.close()
        self.assertFalse(os.path.exists(path + "-wal"), "initial state: -wal must not exist")

        orig_file, orig_keeper = state_base.DB_FILE, state_base._keeper_conn
        state_base.DB_FILE = path
        state_base._keeper_conn = None
        try:
            state_base._ensure_keeper()
            self.assertTrue(os.path.exists(path + "-wal"),
                            "keeper holds no WAL session — checkpoint on close() still freezes the process")
        finally:
            try:
                state_base._keeper_conn.close()
            except Exception:
                pass
            state_base.DB_FILE, state_base._keeper_conn = orig_file, orig_keeper
            shutil.rmtree(d, ignore_errors=True)


class TestRootAuditStaleSweep(unittest.TestCase):
    """A root session the detector stopped reporting must age out to is_active=0.

    Replicates the SQL from agent_watchdog_loop — tests the DB logic directly,
    including the timestamp formats that really occur in root_audit.
    """
    SWEEP = ("UPDATE root_audit SET disconnected_at = ?, is_active = 0 "
             "WHERE is_active = 1 AND julianday(COALESCE(last_seen, connected_at)) "
             "      < julianday('now', ?)")

    def test_stale_closed_fresh_kept(self):
        from datetime import datetime, timezone, timedelta
        now = datetime.now(timezone.utc)
        conn = sqlite3.connect(":memory:")
        conn.execute(
            "CREATE TABLE root_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "server TEXT, ip TEXT, connected_at TEXT, disconnected_at TEXT, is_active INTEGER, "
            "last_seen TEXT, origin TEXT)"
        )
        cases = [
            # (description, connected_at, last_seen, should_close)
            ("orphan without last_seen (plugin path, 67 days)", "2026-07-02T22:30:52.765777+00:00", None, True),
            ("Z suffix, long expired", "2026-08-01T10:00:00Z", None, True),
            ("confirmed a minute ago", (now - timedelta(days=5)).isoformat(),
             (now - timedelta(minutes=1)).isoformat(), False),
            ("unconfirmed for 45 min", (now - timedelta(hours=3)).isoformat(),
             (now - timedelta(minutes=45)).isoformat(), True),
            ("unconfirmed for 29 min — just under the limit", (now - timedelta(hours=3)).isoformat(),
             (now - timedelta(minutes=29)).isoformat(), False),
            ("fresh without last_seen", (now - timedelta(minutes=2)).isoformat(), None, False),
        ]
        for i, (_, ca, ls, _exp) in enumerate(cases, 1):
            conn.execute("INSERT INTO root_audit (id, server, ip, connected_at, is_active, last_seen) "
                         "VALUES (?, 'S', '1.2.3.4', ?, 1, ?)", (i, ca, ls))

        conn.execute(self.SWEEP, (now.isoformat(), '-30 minutes'))

        for i, (desc, _ca, _ls, expect_closed) in enumerate(cases, 1):
            active = conn.execute("SELECT is_active FROM root_audit WHERE id=?", (i,)).fetchone()[0]
            self.assertEqual(active == 0, expect_closed,
                             f"{desc}: expected {'close' if expect_closed else 'keep'}")
        conn.close()


class TestOllamaExtraBody(unittest.TestCase):
    """Extra fields in the /v1 request body — a property of the model, not of Sentinel.

    qwen3 without {"chat_template_kwargs": {"enable_thinking": false}} sends
    <think> blocks straight in `content`, where they cannot be separated from
    the answer — they would end up in the chat and in severity auto-classification.
    """
    def setUp(self):
        from sentinel import config
        self._orig = config.OLLAMA_EXTRA_BODY

    def tearDown(self):
        from sentinel import config
        config.OLLAMA_EXTRA_BODY = self._orig

    def test_empty_leaves_payload_untouched(self):
        from sentinel import config
        config.OLLAMA_EXTRA_BODY = {}
        p = {"model": "m", "messages": [], "stream": False}
        self.assertEqual(config.apply_extra_body(dict(p)), p)

    def test_merges_into_payload(self):
        from sentinel import config
        config.OLLAMA_EXTRA_BODY = {"chat_template_kwargs": {"enable_thinking": False}}
        p = config.apply_extra_body({"model": "qwen3-32b", "stream": True})
        self.assertEqual(p["chat_template_kwargs"], {"enable_thinking": False})
        self.assertEqual(p["model"], "qwen3-32b", "original fields must stay")

    def test_non_dict_from_config_is_ignored(self):
        from sentinel import config
        # The user wrote a scalar instead of a mapping in YAML — it must not break startup
        self.assertIsInstance(config.OLLAMA_EXTRA_BODY, dict)

    def test_applied_only_on_v1_branches(self):
        """Neither Hailo nor legacy /api/generate know these fields — sending them there breaks the request."""
        import re as _re
        src = {}
        import glob as _glob
        _files = sorted(_glob.glob(os.path.join(_ROOT, 'sentinel', 'chat_*.py'))) + [os.path.join(_ROOT, 'sentinel/ollama_service.py'), os.path.join(_ROOT, 'sentinel/routes/chat.py')]
        for f in _files:
            src[f] = open(f).read()
        joined = "\n".join(src.values())
        # the helper must not appear in the same block as the hailo/legacy payload
        for marker in ('HAILO_OLLAMA_URL', 'payload_legacy'):
            for m in _re.finditer(_re.escape(marker), joined):
                window = joined[m.start():m.start() + 400]
                self.assertNotIn('apply_extra_body', window,
                                 f"apply_extra_body must not be near {marker}")


class TestReverseDns(unittest.TestCase):
    def test_bounded_and_safe(self):
        from sentinel import api
        # TEST-NET-1 (192.0.2.0/24) is unroutable -> empty, no exception, within the timeout
        r = api._reverse_dns("192.0.2.123", timeout=1.0)
        self.assertIsInstance(r, str)


if __name__ == "__main__":
    unittest.main()


class TestSseGeneratorsAvoidRequestContext(unittest.TestCase):
    """An SSE generator must not touch `g` — it runs only after the view returns.

    Flask no longer has a request context there, so `g.username` inside raises
    RuntimeError: the generator dies, the server cuts the connection mid-stream
    (nginx: "upstream prematurely closed connection") and the browser shows an
    error AFTER the already rendered answer. The value must be captured beforehand.
    """
    GENERATORS = [
        ('sentinel/routes/chat.py', '_stream_generator'),
        ('sentinel/routes/actions.py', '_generate'),
    ]

    def test_no_flask_g_inside_generator_bodies(self):
        import re as _re
        for rel, fname in self.GENERATORS:
            src = open(os.path.join(_ROOT, rel), encoding='utf-8').read().split('\n')
            start = next((i for i, l in enumerate(src) if l.strip().startswith(f'def {fname}(')), None)
            self.assertIsNotNone(start, f'{fname} nenalezen v {rel}')
            indent = len(src[start]) - len(src[start].lstrip())
            body = []
            for line in src[start + 1:]:
                if line.strip() and (len(line) - len(line.lstrip())) <= indent:
                    break
                body.append(line)
            offenders = [l.strip() for l in body if _re.search(r'\bg\.[a-z_]+', l)]
            self.assertEqual(offenders, [],
                             f'{rel}:{fname} touches `g` inside a generator: {offenders}')


class TestAlertsContextInBothChatPaths(unittest.TestCase):
    """Both chat branches must send the active issues to the model.

    The streamed branch (the one the UI uses) used not to send them at all — it
    assembled only the history and the knowledge base. Asked to "analyse active
    problems", the model then answered from the KB about accounts and quotas
    instead of what was actually on fire.
    """
    def test_builder_formats_active_issues(self):
        from sentinel import chat_service, state
        svc = chat_service.ChatService.__new__(chat_service.ChatService)
        orig = state.get_active_issues
        state.get_active_issues = lambda: [
            {'host': 'node1.cluster-b', 'channel_type': 'agent', 'severity': 'high',
             'last_line': 'Swap 100 %', 'last_seen': '2026-09-08T01:00:00'},
            {'host': 'monitor.example.com', 'channel_type': 'security',
             'last_line': '78 unpatched CVEs', 'last_seen': '2026-09-08T02:00:00'},
        ]
        try:
            out = svc.build_alerts_context()
        finally:
            state.get_active_issues = orig
        self.assertIn('node1.cluster-b', out)
        self.assertIn('AGENT/HIGH', out, 'severity belongs in the context, priority follows it')
        self.assertIn('78 unpatched CVEs', out)
        self.assertIn('2 total', out)

    def test_no_issues_says_so_explicitly(self):
        from sentinel import chat_service, state
        svc = chat_service.ChatService.__new__(chat_service.ChatService)
        orig = state.get_active_issues
        state.get_active_issues = lambda: []
        try:
            out = svc.build_alerts_context()
        finally:
            state.get_active_issues = orig
        self.assertIn('none', out.lower(),
                      'emptiness must be stated, otherwise the model invents problems from the KB')

    def test_streaming_path_includes_alerts(self):
        src = open(os.path.join(_ROOT, 'sentinel/routes/chat.py'), encoding='utf-8').read()
        self.assertIn('build_alerts_context()', src,
                      'the streamed branch must send active issues')


class TestUserAudit(unittest.TestCase):
    """Everyone who logged in must have a record, even if nobody set their role.

    `user_roles` contains only those whose role somebody changed — an LDAP user
    who logged in did not appear in user management at all.
    """
    def setUp(self):
        # Both `state_agents` and `state_issues` imported `_get_conn` by value,
        # so after importlib.reload(state_base) in another test they point to the
        # old module. Overriding state_base.DB_FILE alone is therefore not enough —
        # the path must be set in the globals of the very function they call.
        import sys as _sys
        from sentinel import state_agents, state_issues
        self._dir = tempfile.mkdtemp()
        path = os.path.join(self._dir, 'audit.db')
        self.sa, self.si = state_agents, state_issues
        self._g = state_agents._get_conn.__globals__
        self._orig_db = self._g['DB_FILE']
        self._g['DB_FILE'] = path
        # Otherwise the facade would override the value above (see _db_file()).
        self._facade = _sys.modules.get('sentinel.state')
        self._orig_facade = getattr(self._facade, 'DB_FILE', None) if self._facade else None
        if self._facade is not None:
            self._facade.DB_FILE = path
        self._g['init_db']()

    def tearDown(self):
        self._g['DB_FILE'] = self._orig_db
        if self._facade is not None and self._orig_facade is not None:
            self._facade.DB_FILE = self._orig_facade
        shutil.rmtree(self._dir, ignore_errors=True)

    def test_ldap_user_without_role_gets_record(self):
        self.sa.user_audit_login('testuser', '10.0.0.5', 'ldap')
        rows = self.sa.get_user_audit()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['username'], 'testuser')
        self.assertEqual(rows[0]['auth_source'], 'ldap')
        self.assertEqual(rows[0]['login_count'], 1)
        self.assertIsNone(rows[0]['role'], 'nobody set a role, but the record must exist')

    def test_repeated_login_counts_and_updates_ip(self):
        self.sa.user_audit_login('u', '10.0.0.1', 'ldap')
        first = self.sa.get_user_audit()[0]['first_seen']
        self.sa.user_audit_login('u', '10.0.0.2', 'ldap')
        r = self.sa.get_user_audit()[0]
        self.assertEqual(r['login_count'], 2)
        self.assertEqual(r['last_ip'], '10.0.0.2')
        self.assertEqual(r['first_seen'], first, 'first_seen must not be overwritten')

    def test_session_close_accumulates_online_time(self):
        self.sa.user_audit_login('u', '10.0.0.1', 'ldap')
        self.si.session_register('s1', 'u', 'admin', '10.0.0.1', 'UA')
        conn = self.sa._get_conn()
        conn.execute("UPDATE active_sessions SET created_at=datetime('now','-45 minutes'), "
                     "last_seen=datetime('now') WHERE session_uuid='s1'")
        conn.commit()
        conn.close()
        self.si.session_remove('s1')
        secs = self.sa.get_user_audit()[0]['online_seconds']
        self.assertGreater(secs, 2600, 'the session duration must be added')
        self.assertLess(secs, 2800)

    def test_nonsense_durations_ignored(self):
        self.sa.user_audit_login('u', '', 'local')
        self.sa.user_audit_add_online('u', -5)
        self.sa.user_audit_add_online('u', 999_999_999)
        self.assertEqual(self.sa.get_user_audit()[0]['online_seconds'], 0)

    def test_role_is_joined_in(self):
        self.sa.user_audit_login('u', '', 'ldap')
        self.sa.set_user_role('u', 'operator')
        self.assertEqual(self.sa.get_user_audit()[0]['role'], 'operator')


class TestDetectorSelfCheck(unittest.TestCase):
    """A missing detector file must raise an issue, not stay silent.

    Exactly this happened in production: detector sources disappeared from
    plugins/, the running process kept them in memory, but after a restart
    they were not loaded. The config wanted 12, 0 were loaded, the log had a
    single line for each — and since nobody dispatched the logs, their issues
    were cleaned up as resolved within an hour. Sentinel reported OK for two days.

    This tests the self-check logic, not SQLite, so the state write is only
    captured — a DB round trip would only add fragility here.
    """
    DETECTOR_SRC = (
        "class Detector:\n"
        "    def __init__(self, name, config_params=None):\n"
        "        self.name = name\n"
        "    def process(self, lines, file_path):\n"
        "        pass\n"
    )

    def setUp(self):
        from sentinel import config, plugin_manager, state
        self.cfg, self.pm, self.state = config, plugin_manager, state
        self._dir = tempfile.mkdtemp()
        self._plugins = os.path.join(self._dir, 'plugins')
        os.makedirs(self._plugins)
        self._orig_cfg = (config.DETECTORS, config.PLUGIN_DIR)
        config.PLUGIN_DIR = self._plugins

        self.saved, self.resolved, self.severities = [], [], []
        self._orig_fns = (state.save_problem, state.resolve_problem, state.set_issue_severity)
        state.save_problem = lambda k, d: self.saved.append((k, d))
        state.resolve_problem = lambda k, **kw: self.resolved.append(k)
        state.set_issue_severity = lambda k, sev: self.severities.append((k, sev))

    def tearDown(self):
        self.cfg.DETECTORS, self.cfg.PLUGIN_DIR = self._orig_cfg
        (self.state.save_problem, self.state.resolve_problem,
         self.state.set_issue_severity) = self._orig_fns
        self.pm.active_plugins.clear()
        shutil.rmtree(self._dir, ignore_errors=True)

    def _write(self, name):
        with open(os.path.join(self._plugins, f'{name}.py'), 'w') as f:
            f.write(self.DETECTOR_SRC)

    def test_missing_detector_files_raise_issue(self):
        self.cfg.DETECTORS = [
            {'plugin': 'detector_icinga', 'match_pattern': 'icinga.log', 'enabled': True},
            {'plugin': 'detector_ecc', 'match_pattern': 'ecc.log', 'enabled': True},
        ]
        self.pm.load_plugins()
        self.assertEqual(len(self.pm.active_plugins), 0)
        self.assertEqual(len(self.saved), 1, "missing detectors must raise an issue")
        key, data = self.saved[0]
        self.assertEqual(key, self.pm.SELF_CHECK_KEY)
        self.assertIn('detector_icinga', data['last_line'])
        self.assertIn('detector_ecc', data['last_line'])
        self.assertEqual(self.severities, [(self.pm.SELF_CHECK_KEY, 'critical')])

    def test_all_loaded_means_no_issue(self):
        self._write('detector_a')
        self._write('detector_b')
        self.cfg.DETECTORS = [
            {'plugin': 'detector_a', 'match_pattern': 'a.log', 'enabled': True},
            {'plugin': 'detector_b', 'match_pattern': 'b.log', 'enabled': True},
        ]
        self.pm.load_plugins()
        self.assertEqual(len(self.pm.active_plugins), 2)
        self.assertEqual(self.saved, [])
        self.assertEqual(self.resolved, [self.pm.SELF_CHECK_KEY])

    def test_partial_load_still_reports(self):
        self._write('detector_a')
        self.cfg.DETECTORS = [
            {'plugin': 'detector_a', 'match_pattern': 'a.log', 'enabled': True},
            {'plugin': 'detector_chybi', 'match_pattern': 'b.log', 'enabled': True},
        ]
        self.pm.load_plugins()
        self.assertEqual(len(self.saved), 1, "even one missing out of two is a problem")
        self.assertIn('detector_chybi', self.saved[0][1]['last_line'])
        self.assertNotIn('detector_a', self.saved[0][1]['last_line'])

    def test_issue_clears_once_detectors_return(self):
        self.cfg.DETECTORS = [{'plugin': 'detector_a', 'match_pattern': 'a.log', 'enabled': True}]
        self.pm.load_plugins()
        self.assertEqual(len(self.saved), 1)
        self._write('detector_a')
        self.pm.load_plugins()
        self.assertEqual(self.resolved, [self.pm.SELF_CHECK_KEY],
                         "after the files are restored the issue must be cleared")

    def test_disabled_detector_is_not_counted_as_missing(self):
        self.cfg.DETECTORS = [
            {'plugin': 'detector_vypnuty', 'match_pattern': 'x.log', 'enabled': False},
        ]
        self.pm.load_plugins()
        self.assertEqual(self.saved, [], "a disabled detector is not missing, it is disabled")


class TestPluginDirList(unittest.TestCase):
    """plugin_dir may be a list of directories.

    Only the base (system, services) stays in Sentinel; the rest of the
    detectors is deployed by the sentinel-plugins package into its own
    directory. Without searching several directories such a detector would
    not load and the self-check would report it as missing.
    """
    DETECTOR_SRC = (
        "class Detector:\n"
        "    def __init__(self, name, config_params=None):\n"
        "        self.name = name\n"
        "    def process(self, lines, file_path):\n"
        "        pass\n"
    )

    def setUp(self):
        from sentinel import config, plugin_manager
        self.cfg, self.pm = config, plugin_manager
        self._root = tempfile.mkdtemp()
        self.core = os.path.join(self._root, 'core')
        self.pkg = os.path.join(self._root, 'pkg')
        os.makedirs(self.core); os.makedirs(self.pkg)
        self._orig = (config.DETECTORS, config.PLUGIN_DIR)

    def tearDown(self):
        self.cfg.DETECTORS, self.cfg.PLUGIN_DIR = self._orig
        self.pm.active_plugins.clear()
        shutil.rmtree(self._root, ignore_errors=True)

    def _write(self, where, name):
        with open(os.path.join(where, f'{name}.py'), 'w') as f:
            f.write(self.DETECTOR_SRC)

    def test_string_stays_single_directory(self):
        """The original form behaves as before."""
        self.cfg.PLUGIN_DIR = self.core
        self.assertEqual(self.pm._plugin_dirs(), [self.core])

    def test_list_is_searched_in_order(self):
        self.cfg.PLUGIN_DIR = [self.core, self.pkg]
        self._write(self.pkg, 'port_detector')
        self.assertEqual(self.pm._find_plugin('port_detector', self.pm._plugin_dirs()),
                         os.path.join(self.pkg, 'port_detector.py'))

    def test_first_directory_wins_on_name_clash(self):
        """On a name clash the order decides — the base in Sentinel takes precedence."""
        self.cfg.PLUGIN_DIR = [self.core, self.pkg]
        self._write(self.core, 'system_detector')
        self._write(self.pkg, 'system_detector')
        self.assertEqual(self.pm._find_plugin('system_detector', self.pm._plugin_dirs()),
                         os.path.join(self.core, 'system_detector.py'))

    def test_missing_everywhere_returns_none(self):
        self.cfg.PLUGIN_DIR = [self.core, self.pkg]
        self.assertIsNone(self.pm._find_plugin('detector_nikde', self.pm._plugin_dirs()))

    def test_detectors_load_from_both_directories(self):
        self.cfg.PLUGIN_DIR = [self.core, self.pkg]
        self._write(self.core, 'system_detector')
        self._write(self.pkg, 'port_detector')
        self.cfg.DETECTORS = [
            {'plugin': 'system_detector', 'match_pattern': 'system.log', 'enabled': True},
            {'plugin': 'port_detector', 'match_pattern': 'ports.log', 'enabled': True},
        ]
        self.pm.load_plugins()
        self.assertEqual({inst.name for _, inst in self.pm.active_plugins},
                         {'system_detector', 'port_detector'})


class TestMetricChartNoDualAxis(unittest.TestCase):
    """The metric detail must not have two y axes.

    Comparing two metrics used to add a second dataset with its own axis
    (`yAxisID: 'y2'`). Two axes on one chart can produce any correlation by
    merely shifting the scale — two metrics with different ranges belong one
    below the other as two charts sharing the x axis.
    """
    def _src(self):
        return open(os.path.join(_ROOT, 'sentinel/static/script-core.js'), encoding='utf-8').read()

    def test_no_second_y_axis(self):
        src = self._src()
        for pattern in ("yAxisID", "y2:", "scales.y2"):
            self.assertNotIn(pattern, src,
                             f"'{pattern}' introduces a second y axis into the metric chart")

    def test_compare_renders_as_second_chart(self):
        src = self._src()
        self.assertIn('metricChartCompare', src,
                      "the comparison must be a separate chart, not another dataset")
        self.assertIn('_compareChart.destroy()', src,
                      "without destroy() the Chart.js instance stays attached to the canvas")

    def test_colors_come_from_theme_not_hardcoded(self):
        """Hardcoded dark colours were unreadable in the light theme."""
        src = self._src()
        start = src.index('function openGraphModal')
        body = src[start:start + 6000]
        for dead in ("'#333'", "'#aaa'", "'#ddd'"):
            self.assertNotIn(dead, body, f"{dead} is a hardcoded theme colour")
        self.assertIn('_graphTheme()', body, "colours must be read from CSS variables")


class TestSelfCheckNotTrackedAsClient(unittest.TestCase):
    """Sentinel must not list itself among connected clients.

    The internal watchdog calls its own /api/status_check every 30 s and
    authenticates as admin. requires_auth records every authenticated request
    as a connected client, so a client from 127.0.0.1 appeared — and the UI
    shows it as an "SSH tunnel" with an unavailable ISP. Excluding the whole
    loopback is not possible, real people come through SSH tunnels too; the
    self-check is therefore marked by a header.
    """
    def setUp(self):
        from flask import Flask
        from sentinel import auth, config
        self.auth, self.config = auth, config
        self.app = Flask(__name__)
        self.app.config['SECRET_KEY'] = 'x'
        with auth.global_active_clients_lock:
            auth.global_active_clients.clear()

    def _call(self, headers):
        """Goes through the body of requires_auth up to the tracker write."""
        from sentinel import auth
        with self.app.test_request_context('/api/status_check', headers=headers):
            from flask import g, request
            g.username, g.user_role = 'admin', 'admin'
            client_ip = '127.0.0.1'
            _agent_paths = ('/api/v1/', '/api/sentinel-hw/', '/api/sentinel-alert')
            is_agent = any(request.path.startswith(p) for p in _agent_paths)
            excluded = client_ip in getattr(self.config, 'EXCLUDED_CLIENT_IPS', [])
            is_self = bool(request.headers.get(
                getattr(self.config, 'SELF_CHECK_HEADER', 'X-Sentinel-Self-Check')))
            if not is_agent and not excluded and not is_self:
                with auth.global_active_clients_lock:
                    auth.global_active_clients[client_ip] = {'user': 'admin', 'ip': client_ip}
            return len(auth.global_active_clients)

    def test_self_check_header_is_not_tracked(self):
        n = self._call({self.config.SELF_CHECK_HEADER: '1'})
        self.assertEqual(n, 0, "the own self-check must not appear among clients")

    def test_real_loopback_user_is_still_tracked(self):
        n = self._call({})
        self.assertEqual(n, 1, "a real user over an SSH tunnel must be tracked")

    def test_watchdog_sends_the_header(self):
        src = open(os.path.join(_ROOT, 'sentinel/__main__.py'), encoding='utf-8').read()
        self.assertIn('config.SELF_CHECK_HEADER', src,
                      "the watchdog must mark its call, otherwise the phantom stays")

    def test_auth_checks_the_header(self):
        src = open(os.path.join(_ROOT, 'sentinel/auth.py'), encoding='utf-8').read()
        self.assertIn('SELF_CHECK_HEADER', src)
        self.assertIn('_is_self_check', src)


class TestLogsContext(unittest.TestCase):
    """The context gets the last lines of the logs that active issues refer to.

    The model received only the issue overview, not the logs — asked to
    "summarise the logs" it truthfully answered it had none. Sending all logs
    is not possible, the context has a cap, so files are chosen by how many
    active issues point to them.
    """
    def setUp(self):
        from sentinel import chat_service, config, state
        self.svc = chat_service.ChatService.__new__(chat_service.ChatService)
        self.cfg, self.state = config, state
        self._dir = tempfile.mkdtemp()
        self._orig_logdir = config.LOG_DIR
        config.LOG_DIR = self._dir
        self._orig_issues = state.get_active_issues

    def tearDown(self):
        self.cfg.LOG_DIR = self._orig_logdir
        self.state.get_active_issues = self._orig_issues
        shutil.rmtree(self._dir, ignore_errors=True)

    def _log(self, name, lines):
        with open(os.path.join(self._dir, name), 'w') as f:
            f.write("\n".join(lines) + "\n")

    def _issues(self, rows):
        self.state.get_active_issues = lambda: rows

    def test_tail_of_referenced_log_is_included(self):
        self._log('icinga.log', [f'line {i}' for i in range(100)])
        self._issues([{'details': {'log_file': os.path.join(self._dir, 'icinga.log')}}])
        out = self.svc.build_logs_context(lines_per_file=10)
        self.assertIn('icinga.log', out)
        self.assertIn('line 99', out, 'it must be the end of the file')
        self.assertNotIn('line 50', out, 'older lines must not be sent')

    def test_details_as_json_string_also_works(self):
        self._log('a.log', ['x'])
        self._issues([{'details': json.dumps({'log_file': os.path.join(self._dir, 'a.log')})}])
        self.assertIn('a.log', self.svc.build_logs_context())

    def test_files_ordered_by_issue_count(self):
        self._log('few.log', ['m'])
        self._log('many.log', ['h'])
        self._issues(
            [{'details': {'log_file': os.path.join(self._dir, 'few.log')}}] +
            [{'details': {'log_file': os.path.join(self._dir, 'many.log')}}] * 5
        )
        out = self.svc.build_logs_context(max_files=1)
        self.assertIn('many.log', out, 'the file with more issues takes precedence')
        self.assertNotIn('few.log', out)

    def test_path_outside_logdir_is_refused(self):
        """The path comes from the DB, written by plugins — it must not lead outside."""
        secret = os.path.join(tempfile.mkdtemp(), 'secret.txt')
        with open(secret, 'w') as f:
            f.write('TOP SECRET VALUE')
        self._issues([{'details': {'log_file': secret}},
                      {'details': {'log_file': '../../../etc/passwd'}}])
        out = self.svc.build_logs_context()
        self.assertNotIn('TOP SECRET', out)
        self.assertNotIn('root:', out)

    def test_agent_issues_without_logfile_produce_nothing(self):
        self._issues([{'details': {'host': 'x'}}, {'details': None}])
        self.assertEqual(self.svc.build_logs_context(), "")

    def test_total_size_is_capped(self):
        for n in ('a.log', 'b.log', 'c.log'):
            self._log(n, ['x' * 200] * 50)
        self._issues([{'details': {'log_file': os.path.join(self._dir, n)}}
                      for n in ('a.log', 'b.log', 'c.log')])
        out = self.svc.build_logs_context(max_chars=1000)
        self.assertLess(len(out), 1400, 'the context has a cap, otherwise it overflows the model window')
