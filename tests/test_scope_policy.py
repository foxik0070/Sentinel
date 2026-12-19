"""Permissions and machine scope: every route is classified, resolution of access, the guard, and a restricted user end to end."""
import base64
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, permissions, scope_policy, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


def _full_app():
    """The test app plus the blueprints production registers on top of it (chat_service.py)."""
    app, tmp = _create_test_app()
    svc = app.sentinel_service
    from sentinel.routes import (actions, export, forensics, integrations, chat, windows_ingest, rt, overwatch, aegis, docs)
    for mod in (actions, export, forensics, integrations, chat, windows_ingest, rt, overwatch, aegis, docs):
        try:
            app.register_blueprint(mod.create_blueprint(svc))
        except Exception as e:                                    # noqa: BLE001
            raise AssertionError("cannot register %s for the policy test: %s" % (mod.__name__, e))
    return app, tmp


class TestEveryRouteIsClassified(unittest.TestCase):
    def test_no_route_is_left_out(self):
        orig = state.DB_FILE
        app, tmp = _full_app()
        try:
            missing = []
            for r in app.url_map.iter_rules():
                for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                    if scope_policy.classify(r.rule, m) is None:
                        missing.append("%s %s" % (m, r.rule))
            self.assertEqual(missing, [], "routes without a place in scope_policy.RULES: decide their permission and machine class")
        finally:
            state.DB_FILE = orig
            os.unlink(tmp)

    def test_every_rule_names_a_real_permission_and_class(self):
        for rx, perm, sc, methods in scope_policy.RULES:
            self.assertIn(sc, ("N", "T", "H", "K", "F", "FX", "D"), rx)
            self.assertTrue(perm is None or perm in permissions.PERMS, rx)
            re.compile(rx)

    def test_nothing_machine_wide_is_open_to_a_machine_scope_by_accident(self):
        # these hand out data of all machines at once: never N/F unless filtered on purpose
        for rule in ("/api/export/incidents.csv", "/api/chat/", "/api/analyze/active_issues", "/api/forensics/search", "/api/audit/", "/api/config/view"):
            self.assertEqual(scope_policy.classify(rule, "GET")[1] if scope_policy.classify(rule, "GET") else "?", "D", rule)


class TestResolve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        c = state._get_conn(); c.execute("DELETE FROM user_perms"); c.commit(); c.close()
        self._p = mock.patch.object(config, "USER_SCOPE", {"enabled": True, "allow_incomplete": True}); self._p.start()

    def tearDown(self):
        self._p.stop()

    def test_off_means_everyone_sees_everything(self):
        permissions.put("pat", ["overview"], ["x*"])
        with mock.patch.object(config, "USER_SCOPE", {}):
            self.assertTrue(permissions.resolve("pat", "viewer").unrestricted)
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}), mock.patch.object(scope_policy, "COMPLETE", False):
            self.assertTrue(permissions.resolve("pat", "viewer").unrestricted)       # an unfinished protection cannot be switched on by accident
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}):             # finished: `enabled` alone is enough
            self.assertFalse(permissions.resolve("pat", "viewer").unrestricted)

    def test_roles_and_rows(self):
        self.assertTrue(permissions.resolve("nobody", "viewer").unrestricted)       # no row: as before the feature
        self.assertTrue(permissions.resolve("boss", "superadmin").unrestricted)
        permissions.put("boss", ["overview"], ["x*"])
        self.assertTrue(permissions.resolve("boss", "superadmin").unrestricted)     # a superadmin cannot be restricted
        permissions.put("adm", ["overview", "agents"], [])
        a = permissions.resolve("adm", "admin")
        self.assertEqual((a.perms, a.scope), (frozenset({"overview", "agents"}), None))      # admin without scope: every machine
        permissions.put("view", ["overview"], [])
        v = permissions.resolve("view", "viewer")
        self.assertEqual(v.scope, [])                                                 # others without scope: no machine
        self.assertFalse(v.allows_host("any"))

    def test_patterns(self):
        permissions.put("v", ["agents"], ["login*", "Cluster:alp*", "exact.example.org"])
        a = permissions.resolve("v", "viewer")
        self.assertTrue(a.allows_host("LOGIN1.x")); self.assertTrue(a.allows_host("exact.example.org"))
        self.assertFalse(a.allows_host("other")); self.assertTrue(a.allows_host("other", cluster="alpha"))
        self.assertFalse(a.allows_host("other", cluster="cs")); self.assertFalse(a.allows_host(""))

    def test_new_user_gets_the_minimum_once(self):
        self.assertTrue(permissions.ensure_minimal("newbie"))
        self.assertEqual(permissions.get("newbie")["perms"], list(permissions.MINIMAL))
        permissions.put("newbie", ["overview", "vulns"], ["a*"])
        self.assertFalse(permissions.ensure_minimal("newbie"))                        # never overwrites what a superadmin set
        self.assertEqual(permissions.get("newbie")["perms"], ["overview", "vulns"])

    def test_invalid_input_is_dropped(self):
        r = permissions.put("w", ["overview", "nonsense", "overview"], ["  ", "a*"])
        self.assertEqual(r, {"perms": ["overview"], "scope": ["a*"]})


class TestGuard(unittest.TestCase):
    def acc(self, perms, scope):
        return permissions.Access(perms=frozenset(perms) if perms is not None else None, scope=scope, role="viewer")

    def test_unrestricted_passes_everything(self):
        self.assertIsNone(scope_policy.guard(permissions.FULL, "/api/whatever", "GET", {}))

    def test_permission_is_required(self):
        a = self.acc(["overview"], None)
        self.assertEqual(scope_policy.guard(a, "/api/agents/list", "GET", {})[0], 403)
        self.assertIsNone(scope_policy.guard(self.acc(["agents"], None), "/api/agents/list", "GET", {}))

    def test_unclassified_route_is_closed(self):
        self.assertEqual(scope_policy.guard(self.acc(["agents"], None), "/api/brand-new", "GET", {})[0], 403)

    def test_host_and_key_routes_answer_404_outside_the_scope(self):
        a = self.acc(["agents", "incidents.read"], ["web*"])
        r = "/api/agents/<hostname>/detail"
        self.assertIsNone(scope_policy.guard(a, r, "GET", {"hostname": "web1"}))
        self.assertEqual(scope_policy.guard(a, r, "GET", {"hostname": "db1"}), (404, "Not found"))
        key = lambda k: base64.urlsafe_b64encode(k.encode()).decode().rstrip("=")
        kr = "/api/issues/<key_b64>/detail"
        self.assertIsNone(scope_policy.guard(a, kr, "GET", {"key_b64": key("AGENT|web1|agent_x")}))
        self.assertEqual(scope_policy.guard(a, kr, "GET", {"key_b64": key("AGENT|db1|agent_x")})[0], 404)
        self.assertEqual(scope_policy.guard(a, kr, "GET", {"key_b64": key("SENTINEL|health|disk_low")})[0], 404)   # a finding without a machine
        self.assertEqual(scope_policy.guard(a, kr, "GET", {"key_b64": "%%%"})[0], 404)

    def test_global_and_unfiltered_routes_are_closed_to_a_machine_scope_only(self):
        scoped = self.acc(["overview", "export", "reports", "ai"], ["web*"])
        for rule in ("/api/export/incidents.csv", "/api/reports/monthly_trend", "/api/chat/"):
            self.assertEqual(scope_policy.guard(scoped, rule, "GET", {})[0], 403, rule)
        # an administrator without a machine scope but with fewer permissions is held only by the permissions
        adm = self.acc(["overview", "export"], None)
        self.assertIsNone(scope_policy.guard(adm, "/api/export/incidents.csv", "GET", {}))
        self.assertEqual(scope_policy.guard(adm, "/api/chat/", "POST", {})[0], 403)

    def test_issue_host(self):
        h = scope_policy.issue_host
        self.assertEqual(h("AGENT|web1|agent_x"), "web1"); self.assertEqual(h("SECCENTER|web1|kev"), "web1")
        self.assertIsNone(h("RT|1234")); self.assertIsNone(h({"key": "SENTINEL|health|x", "host": "sentinel"}))
        self.assertEqual(h({"key": "SYSTEM|x", "host": "web2"}), "web2")


class _EndToEndBase(unittest.TestCase):
    PW = "a-real-viewer-password-1"

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        c = state._get_conn()
        c.execute("DELETE FROM agents"); c.execute("DELETE FROM user_perms")
        for h in ("web1", "db1"):
            c.execute("INSERT INTO agents (hostname, token, status) VALUES (?, 't', 'online')", (h,))
        c.commit(); c.close()
        for h in ("web1", "db1"):
            state.save_problem("AGENT|%s|agent_x" % h, {"status": "active", "channel_type": "agent", "host": h, "plugin_name": "agent_x",
                                                           "last_line": "problem on %s MARKER-%s" % (h, h.upper())})
        self.ps = [mock.patch.object(config, "USER_SCOPE", {"enabled": True, "allow_incomplete": True}),
                   mock.patch.object(config, "WEB_VIEWER_USER", "viewer"), mock.patch.object(config, "WEB_VIEWER_PASS", self.PW)]
        for p in self.ps:
            p.start()

    def tearDown(self):
        for p in self.ps:
            p.stop()

    def h(self):
        return {"Authorization": "Basic " + base64.b64encode(b"viewer:" + self.PW.encode()).decode()}

    def super_h(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def _unused(self):
        pass


class TestRestrictedUserEndToEnd(_EndToEndBase):
    def test_scoped_viewer_sees_only_their_machine(self):
        permissions.put("viewer", ["overview", "incidents.read", "agents"], ["web*"])
        agents = self.client.get("/api/agents/list", headers=self.h()).get_json()
        names = [a["hostname"] for a in (agents.get("agents") if isinstance(agents, dict) else agents)]
        self.assertEqual(names, ["web1"])
        body = self.client.get("/api/modal_issues/all", headers=self.h()).get_data(as_text=True)
        self.assertIn("MARKER-WEB1", body); self.assertNotIn("MARKER-DB1", body)
        self.assertEqual(self.client.get("/api/agents/db1/detail", headers=self.h()).status_code, 404)
        self.assertEqual(self.client.get("/api/agents/web1/detail", headers=self.h()).status_code, 200)

    def test_missing_permission_and_global_routes_are_refused(self):
        permissions.put("viewer", ["overview", "incidents.read"], ["web*"])
        self.assertEqual(self.client.get("/api/agents/list", headers=self.h()).status_code, 403)          # no 'agents'
        self.assertEqual(self.client.get("/api/audit", headers=self.h()).status_code, 403)
        self.assertEqual(self.client.get("/api/reports/monthly_trend", headers=self.h()).status_code, 403)   # aggregated in SQL: closed

    def test_a_viewer_with_no_machine_sees_nothing(self):
        permissions.put("viewer", ["incidents.read", "agents"], [])
        self.assertEqual([a["hostname"] for a in (lambda j: j.get("agents") if isinstance(j, dict) else j)(self.client.get("/api/agents/list", headers=self.h()).get_json())], [])
        body = self.client.get("/api/modal_issues/all", headers=self.h()).get_data(as_text=True)
        self.assertNotIn("MARKER", body)

    def test_without_a_row_or_when_off_nothing_changes(self):
        agents = self.client.get("/api/agents/list", headers=self.h()).get_json()
        self.assertEqual(len(agents.get("agents") if isinstance(agents, dict) else agents), 2)            # no row: as before
        permissions.put("viewer", ["overview"], ["web*"])
        with mock.patch.object(config, "USER_SCOPE", {}):
            a = self.client.get("/api/agents/list", headers=self.h()).get_json()
            self.assertEqual(len(a.get("agents") if isinstance(a, dict) else a), 2)

    def test_superadmin_is_never_restricted_and_the_api_sets_rows(self):
        r = self.client.post("/api/users/perms", json={"username": "viewer", "perms": ["overview"], "scope": ["web*"]}, headers=self.super_h())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(permissions.get("viewer")["scope"], ["web*"])
        r = self.client.post("/api/users/perms", json={"username": config.WEB_USER, "perms": [], "scope": []}, headers=self.super_h())
        self.assertEqual(r.status_code, 409)
        agents = self.client.get("/api/agents/list", headers=self.super_h()).get_json()
        self.assertEqual(len(agents.get("agents") if isinstance(agents, dict) else agents), 2)
        self.assertEqual(self.client.post("/api/users/perms", json={"username": "x", "perms": []}, headers=self.h()).status_code, 403)
        self.assertEqual(self.client.delete("/api/users/perms/viewer", headers=self.super_h()).status_code, 200)
        self.assertIsNone(permissions.get("viewer"))
        from sentinel import audit
        self.assertIn("user_perms_set", [x["action"] for x in audit.query(limit=50)[1]])


class TestPhase2Filtering(_EndToEndBase):
    """The routes made F in phase 2: a marker of the other machine must not appear in ANY of their answers."""
    ALL = ["overview", "incidents.read", "incidents.act", "agents", "vulns", "root", "infra", "reports", "ai", "export", "reactions", "forensics"]

    def setUp(self):
        super().setUp()
        from sentinel import vulndb
        c = state._get_conn()
        c.execute("DELETE FROM user_roles WHERE username = 'viewer'")
        c.execute("INSERT INTO user_roles (username, role) VALUES ('viewer', 'admin')")      # an administrator with a machine scope
        for t in ("root_audit", "ai_sessions", "overwatch_nodes"):
            c.execute("DELETE FROM " + t)
        for h in ("web1", "db1"):
            M = h.upper()
            c.execute("INSERT INTO root_audit (server, ip, connected_at, is_active, origin) VALUES (?, '192.0.2.9', '2026-12-01T10:00:00', 1, 'agent')", (h,))
            c.execute("INSERT INTO ai_sessions (host, username, tool, category, pid, started_at, first_seen, last_seen, is_active) "
                      "VALUES (?, 'u', 'tool-%s', 'cli', 1, 't', 't', 't', 1)" % M, (h,))
            c.execute("INSERT INTO issue_comments (problem_key, author, text) VALUES (?, 'x', ?)", ("AGENT|%s|agent_x" % h, "comment %s" % M))
        c.execute("INSERT INTO overwatch_nodes (cluster, node, state, healthy, reported_by, first_seen, last_seen) VALUES ('CL-WEB', 'n1', 'idle', 1, 'web1', 't', 't')")
        c.execute("INSERT INTO overwatch_nodes (cluster, node, state, healthy, reported_by, first_seen, last_seen) VALUES ('CL-DB', 'n2-DB1', 'down', 0, 'db1', 't', 't')")
        c.commit(); c.close()
        v = vulndb._conn()
        for h in ("web1", "db1"):
            v.execute("INSERT OR REPLACE INTO inventory (host, os_id, os_version, kernel, kind, hash, packages, updated, seen, items) VALUES (?, 'debian', '13', 'k', 'deb', 'h', 1, 't', 't', '[]')", (h,))
            v.execute("INSERT INTO host_vulns VALUES (?, 'CVE-2099-%s', 'ADV', 'pkg', '1', '2', 'high', 0, 0, NULL, 'summary-%s')" % ("1111" if h == "web1" else "2222", h.upper()), (h,))
            v.execute("INSERT OR REPLACE INTO posture (host, hash, updated, seen, data) VALUES (?, 'x', 't', 't', ?)", (h, '{"os": {"id": "debian", "name": "OS-%s"}, "firewall": "none"}' % h.upper()))
        v.commit(); v.close()

    def tearDown(self):
        from sentinel import vulndb
        c = state._get_conn(); c.execute("DELETE FROM user_roles WHERE username = 'viewer'"); c.commit(); c.close()
        v = vulndb._conn()
        for t in ("host_vulns", "inventory", "posture"):
            v.execute("DELETE FROM " + t)
        v.commit(); v.close()
        super().tearDown()

    def get(self, url, h):
        r = self.client.get(url, headers=h)
        self.assertLess(r.status_code, 500, url)
        return r.status_code, r.get_data(as_text=True)

    def test_no_marker_of_the_other_machine_in_any_filtered_route(self):
        permissions.put("viewer", self.ALL, ["web*", "CL-WEB"])
        urls = ["/api/vulns/overview", "/api/vulns/cves", "/api/security_center", "/api/root_audit", "/api/root_audit/history", "/api/root_audit/people",
                "/api/ai_sessions", "/api/overwatch/summary", "/api/overwatch/reporters", "/api/overwatch/nodes", "/api/topology/data", "/api/agents/health",
                "/api/agents/detail", "/api/agents/geomap", "/api/modal_issues/all", "/api/incidents", "/api/issues/meta", "/api/issues/triage",
                "/api/issues/comment_counts", "/api/issues/with_deps", "/api/issues/history", "/api/issues/ignored", "/api/issues/tags/all", "/api/issues/tags/counts",
                "/api/status_check", "/api/get_status_html", "/api/overview", "/api/dashboard", "/api/sentinel-alerts/list", "/api/v1/status", "/api/v1/issues", "/api/agents/list", "/api/digest/changes?hours=720"]
        mine = 0
        for u in urls:
            code, body = self.get(u, self.h())
            self.assertEqual(code, 200, "%s must answer (a refused route proves nothing about leaks)" % u)
            for leak in ("DB1", "db1", "CL-DB", "2222", "tool-DB1", "OS-DB1"):
                self.assertNotIn(leak, body, "%s leaks %s" % (u, leak))
            mine += any(m in body for m in ("WEB1", "web1", "CL-WEB", "1111"))
        self.assertGreaterEqual(mine, 8)                      # and the machine they may see IS there (the filter is not just emptying everything)
        # the superadmin sees the other machine in the same routes
        code, body = self.get("/api/vulns/cves", self.super_h()); self.assertIn("2222", body)
        code, body = self.get("/api/ai_sessions", self.super_h()); self.assertIn("tool-DB1", body)

    def test_cve_page_lists_only_my_machines(self):
        permissions.put("viewer", self.ALL, ["web*"])
        code, body = self.get("/api/vulns/cve/CVE-2099-1111", self.h())
        self.assertEqual(code, 200); self.assertIn("web1", body)
        with mock.patch.object(config, "VULN_FETCH_DETAILS", False):
            code, body = self.get("/api/vulns/cve/CVE-2099-2222", self.h())
        self.assertNotIn("db1", body)                         # the id is public knowledge; the machine is not

    def test_a_cluster_pattern_opens_overwatch_of_that_cluster(self):
        permissions.put("viewer", self.ALL, ["cluster:CL-DB"])
        code, body = self.get("/api/overwatch/summary", self.h())
        self.assertIn("CL-DB", body); self.assertNotIn("CL-WEB", body)


if __name__ == "__main__":
    unittest.main()


class TestPhase3Live(unittest.TestCase):
    """Live events and notifications follow the scope."""

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        cls.socketio = cls.app.sentinel_service.socketio

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    PW = "a-real-viewer-password-1"

    def setUp(self):
        c = state._get_conn(); c.execute("DELETE FROM user_perms"); c.execute("DELETE FROM user_roles WHERE username='viewer'")
        c.execute("INSERT INTO user_roles (username, role) VALUES ('viewer', 'admin')"); c.commit(); c.close()
        self.ps = [mock.patch.object(config, "USER_SCOPE", {"enabled": True, "allow_incomplete": True}),
                   mock.patch.object(config, "WEB_VIEWER_USER", "viewer"), mock.patch.object(config, "WEB_VIEWER_PASS", self.PW)]
        for p in self.ps:
            p.start()

    def tearDown(self):
        for p in self.ps:
            p.stop()
        c = state._get_conn(); c.execute("DELETE FROM user_roles WHERE username='viewer'"); c.commit(); c.close()

    def _basic(self, user, pw):
        return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}

    def connect(self, who):
        h = self._basic("viewer", self.PW) if who == "viewer" else self._basic(config.WEB_USER, config.WEB_PASS)
        c = self.socketio.test_client(self.app, headers=h)
        self.assertTrue(c.is_connected())
        return c

    def emitted(self, c, event):
        return [r for r in c.get_received() if r["name"] == event]

    def test_events_reach_only_the_connections_that_may_see_them(self):
        from sentinel import socket_scope
        permissions.put("viewer", ["overview", "incidents.read"], ["web*"])
        v, boss = self.connect("viewer"), self.connect("boss")
        for c in (v, boss):
            c.get_received()
        socket_scope.emit(self.socketio, "new_alert", {"key": "AGENT|web1|x"}, host="web1")
        socket_scope.emit(self.socketio, "new_alert", {"key": "AGENT|db1|x"}, host="db1")
        socket_scope.emit(self.socketio, "issue_resolved", {"key": "AGENT|db1|x"}, host="db1")
        socket_scope.emit(self.socketio, "api_watch_alert", {"message": "no machine"})
        got_v = [r["args"][0].get("key") or r["args"][0].get("message") for r in v.get_received()]
        self.assertEqual(got_v, ["AGENT|web1|x"])              # their machine only; the API watch and the other machine never
        got_boss = [r["args"][0].get("key") or r["args"][0].get("message") for r in boss.get_received()]
        self.assertEqual(sorted(got_boss), sorted(["AGENT|web1|x", "AGENT|db1|x", "AGENT|db1|x", "no machine"]))

    def test_root_events_need_the_root_permission(self):
        from sentinel import socket_scope
        permissions.put("viewer", ["overview", "incidents.read"], ["web*"])
        v = self.connect("viewer"); v.get_received()
        socket_scope.emit(self.socketio, "new_issue", {"key": "AGENT|web1|root"}, host="web1", root=True)
        self.assertEqual(self.emitted(v, "new_issue"), [])
        permissions.put("viewer", ["overview", "incidents.read", "root"], ["web*"])
        v2 = self.connect("viewer"); v2.get_received()
        socket_scope.emit(self.socketio, "new_issue", {"key": "AGENT|web1|root"}, host="web1", root=True)
        self.assertEqual(len(self.emitted(v2, "new_issue")), 1)

    def test_without_the_incident_permission_nothing_arrives(self):
        from sentinel import socket_scope
        permissions.put("viewer", ["overview"], ["web*"])
        v = self.connect("viewer"); v.get_received()
        socket_scope.emit(self.socketio, "new_alert", {"key": "AGENT|web1|x"}, host="web1")
        self.assertEqual(v.get_received(), [])

    def test_nobody_can_join_the_shared_rooms_by_name(self):
        permissions.put("viewer", ["overview", "incidents.read"], ["web*"])
        v = self.connect("viewer"); v.get_received()
        v.emit("join_private", {"room_id": "auth"}); v.emit("join_private", {"room_id": "root"}); v.emit("join_private", {"room_id": "any-device"})
        self.socketio.emit("new_alert", {"key": "AGENT|db1|leak"}, to="auth")
        self.socketio.emit("new_issue", {"key": "AGENT|db1|leak"}, to="root")
        self.assertEqual([r for r in v.get_received() if r["name"] in ("new_alert", "new_issue")], [])
        boss = self.connect("boss"); boss.get_received()                      # an unrestricted connection is in `auth` as before
        self.socketio.emit("new_alert", {"key": "k"}, to="auth")
        self.assertEqual(len(self.emitted(boss, "new_alert")), 1)

    def test_a_key_connection_is_not_resolved_as_a_person(self):
        permissions.put("sock-key", ["overview"], ["nothing*"])               # a person called like the key does not restrict the key
        key = state.create_api_key("sock-key", "read", None, "tester")
        c = self.socketio.test_client(self.app, headers={"X-API-Key": key})
        c.get_received()
        self.socketio.emit("new_alert", {"key": "k"}, to="auth")
        self.assertEqual(len(self.emitted(c, "new_alert")), 1)


class TestNotificationsFollowTheScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        self.p = mock.patch.object(config, "USER_SCOPE", {"enabled": True, "allow_incomplete": True}); self.p.start()
        c = state._get_conn(); c.execute("DELETE FROM user_perms"); c.commit(); c.close()

    def tearDown(self):
        self.p.stop()

    def test_scope_allows(self):
        from sentinel import user_notify as un
        self.assertTrue(un._scope_allows("anyone", "viewer", "agent", "web1"))                 # no row: as before
        permissions.put("sam", ["overview", "incidents.read"], ["web*"])
        self.assertTrue(un._scope_allows("sam", "admin", "agent", "web1"))
        self.assertFalse(un._scope_allows("sam", "admin", "agent", "db1"))                     # another machine
        self.assertFalse(un._scope_allows("sam", "admin", "root", "web1"))                      # ROOT needs the root permission
        permissions.put("sam", ["overview"], ["web*"])
        self.assertFalse(un._scope_allows("sam", "admin", "agent", "web1"))                    # no incident access
        permissions.put("cl", ["incidents.read"], ["cluster:alp*"])
        self.assertTrue(un._scope_allows("cl", "admin", "agent", "x", cluster="alpha"))

    def test_reports_do_not_go_to_a_machine_scope(self):
        from sentinel import user_notify as un
        c = un._conn()
        c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings) VALUES ('sam', 'admin', ?)",
                  ('{"email_on": true, "email": "sam@example.org", "reports": ["weekly"]}',))
        c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings) VALUES ('all', 'admin', ?)",
                  ('{"email_on": true, "email": "all@example.org", "reports": ["weekly"]}',))
        c.commit(); c.close()
        permissions.put("sam", ["overview", "incidents.read"], ["web*"])
        names = [r[0] for r in un.recipients("report:weekly", "", "", "")]
        self.assertIn("all", names); self.assertNotIn("sam", names)


class TestCrawlEveryGetRoute(_EndToEndBase):
    """The proof behind `COMPLETE`: every GET route of the application, called as an administrator with a machine scope (and with
    a key that has one), must not return a trace of a machine outside the scope, whatever the route is classified as."""
    ALL = TestPhase2Filtering.ALL
    # whole words: a git hash in the changelog may contain "db1"; the CVE id of the other machine is public data and is not a leak
    LEAKS = (r"\bDB1\b", r"\bdb1\b", r"CL-DB", r"tool-DB1", r"OS-DB1", r"MARKER-DB1", r"summary-DB1", r"comment DB1", r"tag-DB1", r"old problem DB1", r"n2-DB1")

    def seed(self):
        from sentinel import vulndb
        c = state._get_conn()
        c.execute("DELETE FROM user_roles WHERE username = 'viewer'"); c.execute("INSERT INTO user_roles (username, role) VALUES ('viewer', 'admin')")
        for t in ("root_audit", "ai_sessions", "overwatch_nodes", "issue_history", "issue_tags", "issue_comments", "telemetry"):
            c.execute("DELETE FROM " + t)
        for h in ("web1", "db1"):
            M = h.upper()
            c.execute("INSERT INTO root_audit (server, ip, connected_at, is_active, origin) VALUES (?, '192.0.2.9', '2026-12-01T10:00:00', 1, 'agent')", (h,))
            c.execute("INSERT INTO ai_sessions (host, username, tool, category, pid, started_at, first_seen, last_seen, is_active) VALUES (?, 'u', 'tool-%s', 'cli', 1, 't', 't', 't', 1)" % M, (h,))
            c.execute("INSERT INTO issue_comments (problem_key, author, text) VALUES (?, 'x', ?)", ("AGENT|%s|agent_x" % h, "comment %s" % M))
            c.execute("INSERT INTO issue_tags (problem_key, tag, created_by) VALUES (?, ?, 'x')", ("AGENT|%s|agent_x" % h, "tag-%s" % M))
            c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, last_seen, resolved_at, first_seen) "
                      "VALUES (?, 'agent', ?, 'agent_old', ?, '2026-12-01T00:00:00', '2026-12-01T01:00:00', '2026-12-01T00:00:00')", ("AGENT|%s|agent_old" % h, h, "old problem %s" % M))
            c.execute("INSERT INTO telemetry (category, metric, value) VALUES (?, ?, 1.0)", ("cpu", "cpu.%s" % h))
        c.execute("INSERT INTO overwatch_nodes (cluster, node, state, healthy, reported_by, first_seen, last_seen) VALUES ('CL-WEB', 'n1', 'idle', 1, 'web1', 't', 't')")
        c.execute("INSERT INTO overwatch_nodes (cluster, node, state, healthy, reported_by, first_seen, last_seen) VALUES ('CL-DB', 'n2-DB1', 'down', 0, 'db1', 't', 't')")
        c.commit(); c.close()
        v = vulndb._conn()
        for h in ("web1", "db1"):
            v.execute("INSERT OR REPLACE INTO inventory (host, os_id, os_version, kernel, kind, hash, packages, updated, seen, items) VALUES (?, 'debian', '13', 'k', 'deb', 'h', 1, 't', 't', '[]')", (h,))
            v.execute("INSERT INTO host_vulns VALUES (?, 'CVE-2099-%s', 'ADV', 'pkg', '1', '2', 'high', 0, 0, NULL, 'summary-%s')" % ("1111" if h == "web1" else "2222", h.upper()), (h,))
            v.execute("INSERT OR REPLACE INTO posture (host, hash, updated, seen, data) VALUES (?, 'x', 't', 't', ?)", (h, '{"os": {"id": "debian", "name": "OS-%s"}, "firewall": "none"}' % h.upper()))
        v.commit(); v.close()

    def fill(self, rule, mine):
        h = "web1" if mine else "db1"
        key = lambda k: base64.urlsafe_b64encode(k.encode()).decode().rstrip("=")
        def repl(m):
            name = m.group(2)
            if m.group(1) and m.group(1).startswith("int"):
                return "1"
            if name in ("hostname", "host"):
                return h
            if name == "key_b64":
                return key("AGENT|%s|agent_x" % h)
            if name == "ident":
                return "CVE-2099-1111" if mine else "CVE-2099-2222"
            if name in ("username",):
                return "viewer"
            return "x"
        return re.sub(r"<(?:([a-z]+):)?([a-z_0-9]+)>", repl, rule)

    def crawl(self, headers):
        from sentinel import utils
        self.addCleanup(utils.security._key_history.clear)          # the per-key rate counter is global: do not leave ~700 requests of a test key behind
        self.seed()
        qs = "?host=db1&server=db1&hostname=db1&cluster=CL-DB&a=db1&b=web1&q=db1&osoba=db1&days=30&channel=agent&since=2026-01-01"
        answered, leaks, errors = 0, [], []
        rules = sorted({(r.rule) for r in self.app.url_map.iter_rules() if "GET" in r.methods and not r.rule.startswith("/static")})
        for rule in rules:
            for mine in (False, True):
                url = self.fill(rule, mine) + qs
                try:
                    r = self.client.get(url, headers=headers)
                except Exception as e:                                         # noqa: BLE001
                    errors.append("%s raised %s" % (rule, e)); continue
                if r.status_code >= 500:
                    errors.append("%s %d" % (url.split("?")[0], r.status_code)); continue
                if r.status_code == 200:
                    answered += 1
                body = r.get_data(as_text=True)
                for leak in self.LEAKS:
                    if re.search(leak, body):
                        leaks.append("%s [%s]" % (url.split("?")[0], leak))
        return answered, sorted(set(leaks)), errors

    def test_person_with_a_machine_scope(self):
        permissions.put("viewer", self.ALL, ["web*", "CL-WEB"])
        answered, leaks, errors = self.crawl({"Authorization": "Basic " + base64.b64encode(b"viewer:" + self.PW.encode()).decode()})
        self.assertGreater(answered, 15)
        self.assertEqual(leaks, [], "routes that return a trace of a machine outside the scope")
        self.assertEqual(errors, [], "routes that crash for a restricted user")

    def test_key_with_a_machine_scope(self):
        key = state.create_api_key("crawl-key", "read", None, "tester", hosts=["web*", "CL-WEB"])
        answered, leaks, errors = self.crawl({"X-API-Key": key})
        self.assertGreater(answered, 5)
        self.assertEqual(leaks, [], "routes that return a trace of a machine outside the scope of the key")
        self.assertEqual(errors, [])


class TestActAndKeys(_EndToEndBase):
    def setUp(self):
        super().setUp()
        c = state._get_conn(); c.execute("DELETE FROM user_roles WHERE username='viewer'"); c.commit(); c.close()
        self.key = base64.urlsafe_b64encode(b"AGENT|web1|agent_x").decode().rstrip("=")

    def test_incidents_act_replaces_the_role_for_acknowledge_comment_and_tag(self):
        permissions.put("viewer", ["overview", "incidents.read"], ["web*"])
        self.assertEqual(self.client.post(f"/api/issues/{self.key}/acknowledge", headers=self.h()).status_code, 403)       # no incidents.act
        permissions.put("viewer", ["overview", "incidents.read", "incidents.act"], ["web*"])
        self.assertEqual(self.client.post(f"/api/issues/{self.key}/acknowledge", headers=self.h()).status_code, 200)
        r = self.client.post(f"/api/issues/{self.key}/comments", json={"text": "looking"}, headers=self.h())
        self.assertEqual(r.status_code, 200)
        r = self.client.post(f"/api/issues/{self.key}/tags", json={"tag": "mine"}, headers=self.h())
        self.assertEqual(r.status_code, 200)
        other = base64.urlsafe_b64encode(b"AGENT|db1|agent_x").decode().rstrip("=")
        self.assertEqual(self.client.post(f"/api/issues/{other}/acknowledge", headers=self.h()).status_code, 404)           # not their machine
        # what stays with the role: ignoring and deleting
        self.assertIn(self.client.post(f"/api/issues/{self.key}/ignore", headers=self.h()).status_code, (403,))
        self.assertIn(self.client.post(f"/api/issues/{self.key}/delete", headers=self.h()).status_code, (403,))

    def test_a_viewer_without_a_row_still_cannot_act(self):
        self.assertEqual(self.client.post(f"/api/issues/{self.key}/acknowledge", headers=self.h()).status_code, 403)

    def test_key_machine_scope_is_stored_listed_and_enforced(self):
        key = state.create_api_key("scoped-key", "read", None, "tester", hosts=["web*", "  ", "cluster:x"])
        rec = state.verify_api_key(key)
        self.assertEqual(rec["hosts"], ["web*", "cluster:x"])
        self.assertIn('"web*"', [k for k in state.list_api_keys() if k["name"] == "scoped-key"][0]["hosts"])
        names = [a["hostname"] for a in (lambda j: j.get("agents") if isinstance(j, dict) else j)(self.client.get("/api/agents/list", headers={"X-API-Key": key}).get_json())]
        self.assertEqual(names, ["web1"])
        self.assertEqual(self.client.get("/api/agents/db1/detail", headers={"X-API-Key": key}).status_code, 404)
        free = state.create_api_key("free-key", "read", None, "tester")
        self.assertEqual(len(self.client.get("/api/agents/list", headers={"X-API-Key": free}).get_json().get("agents")), 2)       # no scope: as before

    def test_the_api_takes_hosts_when_a_key_is_made(self):
        r = self.client.post("/api/apikeys", json={"name": "via-api", "scope": "read", "hosts": ["web*"]}, headers=self.super_h())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(state.verify_api_key(r.get_json()["token"])["hosts"], ["web*"])
        self.assertEqual(self.client.post("/api/apikeys", json={"name": "bad", "scope": "read", "hosts": "web*"}, headers=self.super_h()).status_code, 400)
