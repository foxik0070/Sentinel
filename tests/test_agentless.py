"""Network view of machines without an agent: TCP connect only, inside allowed ranges, never an agent's machine."""
import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import agentless, config, state, vulndb  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


def listener(banner=b"SSH-2.0-test\r\n"):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(5)
    port = s.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.sendall(banner)
            finally:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s, port


class TestScan(unittest.TestCase):
    def test_open_closed_and_banner(self):
        s, port = listener()
        try:
            closed = socket.socket(); closed.bind(("127.0.0.1", 0)); cp = closed.getsockname()[1]; closed.close()   # nobody listens there now
            with mock.patch.object(agentless, "BANNER_PORTS", {port}):
                r = agentless.scan_host("127.0.0.1", [port, cp], timeout=1.0)
            self.assertTrue(r["up"])
            self.assertEqual(r["ports"], [{"port": port, "banner": "SSH-2.0-test"}])
        finally:
            s.close()

    def test_a_refused_connection_means_the_machine_is_there(self):
        closed = socket.socket(); closed.bind(("127.0.0.1", 0)); cp = closed.getsockname()[1]; closed.close()
        r = agentless.scan_host("127.0.0.1", [cp], timeout=1.0)
        self.assertEqual(r, {"up": True, "ports": []})

    def test_a_hostile_banner_is_reduced_to_printable_text(self):
        s, port = listener(b"\x1b[31m<script>alert(1)</script>\x00\xff" + b"A" * 500)
        try:
            with mock.patch.object(agentless, "BANNER_PORTS", {port}):
                b = agentless.scan_host("127.0.0.1", [port])["ports"][0]["banner"]
            self.assertNotIn("\x1b", b); self.assertLessEqual(len(b), 120)
        finally:
            s.close()


class TestTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        state.register_new_agent("has-agent-01", "t" * 64)
        c = state._get_conn()
        c.execute("UPDATE agents SET ip_addresses=? WHERE hostname='has-agent-01'", (json.dumps(["192.0.2.50"]),)); c.commit(); c.close()
        self.tmpf = tempfile.NamedTemporaryFile("w", suffix=".hosts", delete=False)
        self.tmpf.write("127.0.0.1 localhost\n192.0.2.10 nas # comment\n192.0.2.50 has-agent-01\n192.0.2.11 gone\n198.51.100.9 outside\nnot-an-ip x\n192.0.2.12 has-agent-01\n")
        self.tmpf.close()

    def tearDown(self):
        os.unlink(self.tmpf.name)

    def cfg(self, **kw):
        return dict({"enabled": True, "allowed_ranges": ["192.0.2.0/24"], "hosts_file": self.tmpf.name}, **kw)

    def test_only_allowed_ranges_and_never_a_machine_with_an_agent(self):
        t = {x["name"]: x["ip"] for x in agentless.targets(self.cfg())}
        self.assertEqual(t, {"nas": "192.0.2.10", "gone": "192.0.2.11"})        # not loopback, not outside, not the agent by name or address

    def test_without_an_allowed_range_nothing_is_ever_touched(self):
        self.assertEqual(agentless.targets({"enabled": True, "hosts_file": self.tmpf.name}), [])
        self.assertEqual(agentless.targets({"enabled": True, "allowed_ranges": ["nonsense"], "hosts_file": self.tmpf.name}), [])

    def test_ignore_and_explicit_hosts(self):
        t = {x["name"] for x in agentless.targets(self.cfg(ignore=["gone"], hosts=["router=192.0.2.1", {"name": "tv", "ip": "192.0.2.77"}, "198.51.100.1"]))}
        self.assertEqual(t, {"nas", "router", "tv"})

    def test_run_stores_and_listing_marks_risky_ports_and_removes_vanished_hosts(self):
        base = os.path.splitext(state.DB_FILE)[0] + "_vulns.db"
        for suf in ("", "-wal", "-shm"):
            try:
                os.unlink(base + suf)
            except OSError:
                pass
        fake = {"192.0.2.10": {"up": True, "ports": [{"port": 23, "banner": ""}, {"port": 80, "banner": ""}]}, "192.0.2.11": {"up": False, "ports": []}}
        with mock.patch.object(agentless, "scan_host", side_effect=lambda ip, ports, timeout=1.0: fake[ip]):
            self.assertEqual(agentless.run(self.cfg()), 2)
        rows = {r["name"]: r for r in agentless.listing()}
        self.assertEqual((rows["nas"]["up"], rows["nas"]["risky"]), (True, ["telnet"]))
        self.assertFalse(rows["gone"]["up"]); self.assertEqual(rows["gone"]["last_up"], "")
        with mock.patch.object(agentless, "scan_host", side_effect=lambda ip, ports, timeout=1.0: {"up": True, "ports": []}):
            agentless.run(self.cfg(ignore=["nas"]))
        self.assertEqual([r["name"] for r in agentless.listing()], ["gone"])

    def test_off_by_default(self):
        with mock.patch.object(config, "AGENTLESS_SCAN", {}):
            self.assertFalse(agentless.run_if_due())
        self.assertEqual(agentless.run({"allowed_ranges": ["192.0.2.0/24"], "hosts_file": self.tmpf.name}), 0)     # not enabled

    def test_the_api_lists_them_for_admins_only(self):
        client = self.app.test_client()
        h = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        o = client.get("/api/security_center", headers=h).get_json()
        self.assertIn("agentless", o)
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            v = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            self.assertEqual(client.get("/api/security_center", headers=v).status_code, 403)


if __name__ == "__main__":
    unittest.main()
