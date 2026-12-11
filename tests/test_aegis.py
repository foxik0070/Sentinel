"""Aegis network sensor: ingest storage, findings, suppression, commands, reads."""
import json
import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import Flask

from sentinel import state_base, state_aegis as sa
from sentinel.routes import aegis as aegis_routes

_sqlite = state_base.sqlite3


def _schema():
    """The aegis tables exactly as state_base creates them."""
    src = open(os.path.join(_ROOT, "sentinel", "state_base.py"), encoding="utf-8").read()
    tables = re.findall(r"c\.execute\('''(CREATE TABLE IF NOT EXISTS aegis_.*?)'''\)", src, re.S)
    idx = re.findall(r"c\.execute\('(CREATE (?:UNIQUE )?INDEX IF NOT EXISTS idx_aegis[^']*)'\)", src)
    return tables + idx


PAYLOAD = {
    "host": "sensor-1", "version": "2026.12.001",
    "status": {"suricata": "active", "suricata_rss": 1000},
    "ports": {"br0": {"rx_bytes": 1000, "tx_bytes": 0, "up": True}},
    "suricata": {"packets": 100, "drops": 0, "alerts": 2},
    "hw": {"cpu": [10, 20, 30, 40], "temps": {"soc-thermal": 45.0}, "mem": {"available": 10}},
    "alerts": [
        {"sid": 2000001, "signature": "ET MALWARE Test C2", "category": "A Network Trojan was detected",
         "severity": 1, "src_ip": "192.168.2.10", "dest_ip": "203.0.113.5", "dest_port": 443,
         "dns": {"rrname": "bad.example"}},
        {"sid": 2000002, "signature": "ET INFO noise", "category": "Misc activity", "severity": 3,
         "src_ip": "192.168.2.11", "dest_ip": "198.51.100.1"},
    ],
    "flows": [{"ip": "192.168.2.10", "peer": "203.0.113.5", "port": 443, "proto": "TCP", "app": "tls",
               "out": 100, "in": 900, "n": 2}],
    "macs": {"192.168.2.10": "aa:bb:cc:00:00:01"},
    "dns": [{"ip": "192.168.2.10", "name": "bad.example", "type": "A", "n": 3}],
    "tls": [{"ip": "192.168.2.10", "name": "cdn.example", "n": 1}],
}


class Base(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = _sqlite.connect(self.db)
        for stmt in _schema():
            conn.execute(stmt)
        conn.execute("CREATE TABLE problems (key TEXT PRIMARY KEY, status TEXT)")
        conn.commit()
        conn.close()
        self._orig = sa._get_conn
        sa._get_conn = lambda: _sqlite.connect(self.db)

    def tearDown(self):
        sa._get_conn = self._orig
        os.unlink(self.db)


class TestStore(Base):
    def test_schema_has_all_tables(self):
        names = {re.search(r"aegis_\w+", s).group(0) for s in _schema() if s.startswith("CREATE TABLE")}
        self.assertEqual(names, {"aegis_sensors", "aegis_samples", "aegis_alerts", "aegis_devices",
                                 "aegis_traffic", "aegis_names", "aegis_suppress", "aegis_commands",
                                 "aegis_blocks", "aegis_block_offers", "aegis_block_settings"})

    def test_repeated_reports_aggregate_not_duplicate(self):
        sa.ingest("sensor-1", PAYLOAD)
        sa.ingest("sensor-1", PAYLOAD)
        self.assertEqual(len(sa.sensors()), 1)
        d = sa.devices(days=1)
        self.assertEqual(len(d), 1)
        self.assertEqual((d[0]["bytes_out"], d[0]["bytes_in"], d[0]["flows"]), (200, 1800, 4))
        self.assertEqual(d[0]["mac"], "aa:bb:cc:00:00:01")
        det = sa.device_detail("192.168.2.10")
        self.assertEqual(det["names"][0]["n"], 6)

    def test_new_alerts_returned_for_findings(self):
        new, _ = sa.ingest("sensor-1", PAYLOAD)
        self.assertEqual([a["sid"] for a in new], [2000001, 2000002])

    def test_suppression_marks_and_hides(self):
        sa.suppress_add(2000001, "", "known", "admin")
        new, _ = sa.ingest("sensor-1", PAYLOAD)
        self.assertEqual([a["sid"] for a in new], [2000002])
        self.assertEqual(sa.alerts()["total"], 1)
        self.assertEqual(sa.alerts(include_suppressed=True)["total"], 2)
        self.assertEqual(sa.alert_stats()["suppressed"], 1)

    def test_suppression_per_ip(self):
        sa.suppress_add(2000001, "203.0.113.99", "", "admin")
        new, _ = sa.ingest("sensor-1", PAYLOAD)
        self.assertIn(2000001, [a["sid"] for a in new])
        sa.suppress_add(2000001, "203.0.113.5", "", "admin")
        new, _ = sa.ingest("sensor-1", PAYLOAD)
        self.assertNotIn(2000001, [a["sid"] for a in new])

    def test_command_sent_once_and_result_recorded(self):
        cid = sa.command_add("sensor-1", "rules_update", "admin")
        self.assertEqual(sa.command_add("sensor-1", "rules_update", "admin"), cid)  # no duplicates
        _, cmds = sa.ingest("sensor-1", PAYLOAD)
        self.assertEqual(cmds, [{"id": cid, "cmd": "rules_update"}])
        _, cmds = sa.ingest("sensor-1", PAYLOAD)
        self.assertEqual(cmds, [])
        sa.ingest("sensor-1", dict(PAYLOAD, command_results=[{"id": cid, "ok": True, "output": "ok"}]))
        self.assertEqual(sa.commands("sensor-1")[0]["status"], "done")

    def test_unknown_command_rejected(self):
        with self.assertRaises(ValueError):
            sa.command_add("sensor-1", "shell", "admin")

    def test_lookup_ip_and_name(self):
        sa.ingest("sensor-1", PAYLOAD)
        r = sa.lookup("203.0.113.5")
        self.assertEqual(r["talkers"][0]["ip"], "192.168.2.10")
        self.assertEqual(len(r["alerts"]), 1)
        r = sa.lookup("bad.example")
        self.assertEqual(r["clients"][0]["ip"], "192.168.2.10")
        self.assertEqual(len(r["alerts"]), 1)   # found in the alert's DNS data

    def test_series_rates_and_counter_reset(self):
        conn = _sqlite.connect(self.db)
        t0 = datetime.now(timezone.utc) - timedelta(minutes=3)
        for i, rx in enumerate((1000, 61000, 500)):   # third: reboot resets the counter
            conn.execute("INSERT INTO aegis_samples (host, ts, data) VALUES (?,?,?)",
                         ("sensor-1", (t0 + timedelta(minutes=i)).isoformat(),
                          json.dumps({"ports": {"br0": {"rx_bytes": rx, "tx_bytes": 0}}})))
        conn.commit()
        conn.close()
        pts = sa.series("sensor-1", hours=1)
        self.assertAlmostEqual(pts[0]["ports"]["br0"]["rx"], 1000.0)
        self.assertEqual(pts[1]["ports"]["br0"]["rx"], 0)

    def test_quiet_issue_keys(self):
        sa.ingest("sensor-1", PAYLOAD)
        conn = _sqlite.connect(self.db)
        conn.execute("INSERT INTO problems VALUES ('AEGIS|sensor-1|sid:2000001', 'active')")
        conn.execute("INSERT INTO problems VALUES ('AEGIS|sensor-1|sid:999', 'active')")
        conn.commit()
        conn.close()
        self.assertEqual(sa.quiet_issue_keys(6), ["AEGIS|sensor-1|sid:999"])

    def test_prune_keeps_recent(self):
        sa.ingest("sensor-1", PAYLOAD)
        sa.prune()
        self.assertEqual(sa.alerts(include_suppressed=True)["total"], 2)


class TestRoute(Base):
    def setUp(self):
        super().setUp()
        self.app = Flask(__name__)
        self.app.register_blueprint(aegis_routes.create_blueprint(mock.Mock()))
        self.client = self.app.test_client()
        self.saved = []
        for p in (mock.patch("sentinel.state.verify_agent_token", side_effect=lambda h, t: t == "ok"),
                  mock.patch("sentinel.state.save_problem", side_effect=lambda k, d: self.saved.append((k, d))),
                  mock.patch("sentinel.state.resolve_problem"),
                  mock.patch("sentinel.utils.channel_for_plugin", return_value="security")):
            p.start()
            self.addCleanup(p.stop)

    def _post(self, body, token="ok"):
        h = {"Content-Type": "application/json"}
        if token:
            h["X-Aegis-Token"] = token
        return self.client.post("/api/aegis/ingest", data=json.dumps(body), headers=h)

    def test_requires_token(self):
        self.assertEqual(self._post(PAYLOAD, token=None).status_code, 401)
        self.assertEqual(self._post(PAYLOAD, token="bad").status_code, 401)

    def test_rejects_bad_host(self):
        self.assertEqual(self._post(dict(PAYLOAD, host="../x")).status_code, 400)

    def test_only_major_alerts_become_findings(self):
        r = self._post(PAYLOAD)
        self.assertEqual(r.status_code, 200)
        self.assertEqual([k for k, _ in self.saved], ["AEGIS|sensor-1|sid:2000001"])
        d = self.saved[0][1]
        self.assertEqual(d["db_severity"], "critical")   # trojan category
        self.assertEqual(d["plugin_name"], "aegis_ids")
        self.assertIn("192.168.2.10 → 203.0.113.5:443", d["last_line"])


class TestUiEscaping(unittest.TestCase):
    """Names from DNS are attacker data: onclick arguments must not break out."""

    def test_onclick_argument_cannot_break_out(self):
        import shutil
        import subprocess
        if not shutil.which("node"):
            self.skipTest("node not installed")
        here = os.path.dirname(os.path.abspath(__file__))
        out = subprocess.run(["node", os.path.join(here, "aegis_onclick_escape.js"),
                              os.path.join(_ROOT, "sentinel", "static", "script-aegis.js")],
                             capture_output=True, text=True, timeout=30)
        self.assertTrue(out.stdout.startswith("SAFE"), out.stdout + out.stderr)

    def test_no_quoted_escape_in_onclick(self):
        src = open(os.path.join(_ROOT, "sentinel", "static", "script-aegis.js"), encoding="utf-8").read()
        self.assertNotIn("'${_aegE(", src)


if __name__ == "__main__":
    unittest.main()
