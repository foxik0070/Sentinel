"""Agent, ktery se prestal hlasit, zalozi nalez; ohlasene zastaveni se rozlisi.

Dosud se jen prepnul stav na OFFLINE — bez nalezu a bez upozorneni.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, nalezy_text  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

KEY = "AGENT|web-01|agent_offline"


class TestAgentOffline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.token = "t" * 64
        state.register_new_agent("web-01", self.token)
        if state.get_problem(KEY):
            state.mark_resolved(KEY)

    def _ingest(self, payload):
        payload = {"hostname": "web-01", "events": [], **payload}
        with patch("threading.Thread"):  # notifikace v testu nespoustet
            return self.client.post("/api/v1/agent/ingest", json=payload,
                                    headers={"Authorization": f"Bearer {self.token}"})

    def test_zmizel_bez_rozlouceni(self):
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00")
        p = state.get_problem(KEY)
        self.assertIsNotNone(p)
        self.assertIn("bez rozloučení", p.get("last_line") or "")

    def test_ohlasene_zastaveni_a_navrat(self):
        r = self._ingest({"stopping": {"reason": "systemctl stop"}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        conn = state._get_conn()
        stopped, reason = conn.execute(
            "SELECT stopped_at, stop_reason FROM agents WHERE hostname='web-01'").fetchone()
        conn.close()
        self.assertTrue(stopped)
        self.assertEqual(reason, "systemctl stop")
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00", stopped, reason)
        self.assertIn("byl zastaven", state.get_problem(KEY).get("last_line"))
        # agent se vrati -> nalez se vyresi a zaznam o zastaveni zmizi
        self._ingest({})
        p = state.get_problem(KEY)
        self.assertTrue(p is None or p.get("status") not in ("active", "validating", "acknowledged"))
        conn = state._get_conn()
        self.assertIsNone(conn.execute(
            "SELECT stopped_at FROM agents WHERE hostname='web-01'").fetchone()[0])
        conn.close()

    def test_dilci_hlaseni_nezavira_nalezy(self):
        tok = "a" * 64
        state.register_new_agent("sentinel-alert-t", tok, category="alert")
        key = "AGENT|sentinel-alert-t|fail2ban"
        with patch("threading.Thread"):
            for _ in range(2):
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "fail2ban", "status": "WARNING", "message": "ban 192.0.2.9"}]})
            for _ in range(4):  # heartbeaty bez nalezu
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "sentinel_alert", "status": "OK", "message": "heartbeat"}]})
        p = state.get_problem(key)
        self.assertIsNotNone(p)
        self.assertIn(p.get("status"), ("active", "validating", "acknowledged"))

    def test_gzip_telo(self):
        import gzip, json as _j
        body = gzip.compress(_j.dumps({"hostname": "web-01", "events": []}).encode())
        with patch("threading.Thread"):
            r = self.client.post("/api/v1/agent/ingest", data=body,
                                 headers={"Authorization": f"Bearer {self.token}",
                                          "Content-Type": "application/json",
                                          "Content-Encoding": "gzip"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def test_texty_cs_en(self):
        p = {"host": "web-01", "since": "2026-12-07 10:00", "stopped": True, "reason": "systemctl stop"}
        self.assertIn("byl zastaven", nalezy_text.text("", "cs", code="agent_offline", params=p))
        self.assertIn("was stopped", nalezy_text.text("", "en", code="agent_offline", params=p))
        self.assertEqual(nalezy_text.nazev("agent_offline", "en"), "Agent not reporting")


if __name__ == "__main__":
    unittest.main()
