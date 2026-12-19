"""UI stage 6: the agent list carries the cluster and an incident summary; PWA files."""
import base64
import os
import unittest
from unittest import mock

from tests.test_routes import _create_test_app

from sentinel import config, state

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


def _hdr(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


class AgentList(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        with mock.patch("sentinel.notifier.notify"):
            for key, ch, host, sev in (("A|1", "agent", "node1.cluster-a", "medium"),
                                       ("A|2", "security", "node1.cluster-a", "critical"),
                                       ("R|1", "root", "node1.cluster-a", "critical"),
                                       ("A|3", "agent", "other", "low")):
                state.save_problem(key, {"status": "active", "channel_type": ch, "host": host,
                                         "last_line": key, "plugin_name": "p", "severity": sev})
        state.register_new_agent("node1.cluster-a", "t1")
        state.register_new_agent("no-incidents", "t2")

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _agents(self, hdr):
        with mock.patch.object(config, "HOST_CLUSTER_RULES", [{"pattern": "cluster-a", "cluster": "cluster-a"}]):
            r = self.client.get("/api/agents/list", headers=hdr)
        self.assertEqual(r.status_code, 200)
        return {a["hostname"]: a for a in r.get_json()["agents"]}

    def test_cluster_and_incident_summary(self):
        a = self._agents(_hdr(config.WEB_USER, config.WEB_PASS))
        self.assertEqual(a["node1.cluster-a"]["cluster"], "CLUSTER-A")
        self.assertEqual(a["node1.cluster-a"]["issues"]["count"], 3)
        self.assertEqual(a["no-incidents"]["issues"], {"count": 0, "worst": None})
        self.assertNotIn("token", a["node1.cluster-a"])

    def test_root_visible_only_to_admin(self):
        with mock.patch.object(config, "WEB_VIEWER_USER", "reader"), \
             mock.patch.object(config, "WEB_VIEWER_PASS", "reader-pass"):
            a = self._agents(_hdr("reader", "reader-pass"))
        self.assertEqual(a["node1.cluster-a"]["issues"]["count"], 2)


class PWA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.app.static_folder = _STATIC
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def test_manifest_without_login(self):
        r = self.client.get("/manifest.webmanifest")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/manifest+json")
        m = r.get_json(force=True)
        self.assertEqual(m["display"], "standalone")
        for icon in m["icons"]:
            self.assertTrue(os.path.isfile(os.path.join(_STATIC, icon["src"].split("/static/", 1)[1])), icon["src"])
        self.assertTrue(any(i.get("purpose") == "maskable" for i in m["icons"]))

    def test_service_worker_from_root(self):
        r = self.client.get("/sw.js")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/javascript")
        self.assertIn("no-cache", r.headers.get("Cache-Control", ""))

    def test_sw_does_not_cache_api_or_pages(self):
        src = open(os.path.join(_STATIC, "sw.js"), encoding="utf-8").read()
        # only versioned /static/ is cached; no cache.put outside this branch
        self.assertEqual(src.count("c.put("), 1)
        self.assertIn("url.pathname.startsWith('/static/') && url.searchParams.has('v')", src)
        self.assertNotIn("/api/", src.split("const OFFLINE")[0].split("self.addEventListener('fetch'")[0])


if __name__ == "__main__":
    unittest.main()
