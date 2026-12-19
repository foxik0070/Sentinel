"""Router blocking from Aegis: blacklist auto-block, HA offers, UI controls."""
import os
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import aegis_block as ab, config
from tests.test_aegis import _schema, _sqlite

PUB = "1.2.3.4"


class Resp:
    def __init__(self, code=200, data=None):
        self.status_code = code
        self._d = data if data is not None else {"ok": True}
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._d


class Base(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        c = _sqlite.connect(self.db)
        for stmt in _schema():
            c.execute(stmt)
        c.commit()
        c.close()
        self.p = [mock.patch.object(ab, "_get_conn", lambda: _sqlite.connect(self.db)),
                  mock.patch.object(config, "AEGIS_BLOCKING",
                                    {"service_token": "t" * 40, "never_block": ["8.8.8.0/24"]}, create=True)]
        for x in self.p:
            x.start()
        ab._recent.clear()
        ab._rate["offer"].clear()
        ab._rate["auto"].clear()
        self.calls = []
        self.post = mock.patch.object(ab.requests, "post",
                                      side_effect=lambda url, **kw: (self.calls.append((url, kw["json"])), Resp())[1])
        self.post.start()

    def tearDown(self):
        self.post.stop()
        for x in self.p:
            x.stop()
        os.unlink(self.db)


class TestRules(Base):
    def test_defaults_on(self):
        st = ab.settings()
        self.assertTrue(st["enabled"] and st["offer_ha"] and st["auto_blacklist"])
        self.assertEqual(st["days"], 30)

    def test_blockable(self):
        self.assertTrue(ab.blockable(PUB))
        for ip in ("192.168.2.5", "10.0.0.1", "127.0.0.1", "8.8.8.8", "x", "203.0.113.5"):
            self.assertFalse(ab.blockable(ip), ip)

    def test_external_ip(self):
        self.assertEqual(ab.external_ip({"src_ip": "192.168.2.5", "dest_ip": PUB}), PUB)
        self.assertEqual(ab.external_ip({"src_ip": PUB, "dest_ip": "192.168.2.5"}), PUB)
        self.assertIsNone(ab.external_ip({"src_ip": "192.168.2.5", "dest_ip": "10.0.0.1"}))

    def test_blacklist_auto_block_inbound_once(self):
        a = {"sid": 2400001, "signature": "ET DROP Spamhaus DROP Listed Traffic Inbound group 1",
             "severity": 2, "src_ip": PUB, "dest_ip": "192.168.2.253"}
        ab.process_alerts("s", [a, a])
        self.assertEqual(len(self.calls), 1)
        url, body = self.calls[0]
        self.assertTrue(url.endswith("/api/mikrotik/block"))
        self.assertEqual((body["ip"], body["timeout"]), (PUB, "30d"))
        self.assertEqual(ab.listing()["items"][0]["source"], "blacklist")

    def test_blacklist_not_outbound_and_respects_switch(self):
        ab.process_alerts("s", [{"signature": "ET CINS Active Threat", "severity": 2,
                                 "src_ip": "192.168.2.5", "dest_ip": PUB}])
        ab.save_settings({"auto_blacklist": False})
        ab.process_alerts("s", [{"signature": "ET DROP Dshield Block Listed Source", "severity": 2,
                                 "src_ip": "5.6.7.8", "dest_ip": "192.168.2.253"}])
        self.assertEqual(self.calls, [])

    def test_disabled_does_nothing(self):
        ab.save_settings({"enabled": False})
        ab.process_alerts("s", [{"signature": "ET DROP Dshield", "src_ip": PUB, "dest_ip": "192.168.2.1"}])
        self.assertEqual(self.calls, [])

    def test_not_configured(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {}):
            self.assertFalse(ab.block(PUB, 30, "ui")[0])
        self.assertEqual(self.calls, [])

    def test_unblock_marks_removed(self):
        ab.block(PUB, 0, "ui", user="admin")
        self.assertEqual(self.calls[0][1]["timeout"], "")
        ab.unblock(PUB, "admin")
        self.assertTrue(self.calls[-1][0].endswith("/api/mikrotik/unblock"))
        with mock.patch.object(ab.requests, "get", return_value=Resp(200, {"ips": {}, "connected": True})):
            self.assertEqual(ab.listing()["items"], [])


class TestOffers(Base):
    def _users(self, lang="cs", role="admin"):
        return [("adm", role, {"ha_on": True, "ha_url": "http://ha", "lang": lang}, "enc")]

    def _send(self, alert, users=None, want=True):
        sent = []
        with mock.patch("sentinel.user_notify._all_users", return_value=users or self._users()), \
             mock.patch("sentinel.user_notify._current_role", side_effect=lambda u, r: r), \
             mock.patch("sentinel.user_notify._decrypt", return_value="w" * 20), \
             mock.patch("sentinel.user_notify.wants_incident", return_value=want), \
             mock.patch("sentinel.user_notify.send_ha",
                        side_effect=lambda *a, **kw: sent.append((a, kw))):
            ab.process_alerts("s", [alert])
        return sent

    def _offer(self, users=None, want=True):
        return self._send({"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1,
                           "category": "A Network Trojan was detected",
                           "src_ip": "192.168.2.5", "dest_ip": PUB, "dest_port": 443}, users, want)

    def test_severe_alert_offer_when_auto_off(self):
        ab.save_settings({"auto_severe": False})
        sent = self._offer()
        self.assertEqual(len(sent), 1)
        (url, wh, title, body), kw = sent[0]
        self.assertIn("ET MALWARE C2", title)
        self.assertIn("kritické", title)
        self.assertIn("Zablokovat %s (30 dní)" % PUB, body)
        token = kw["extra"]["token"]
        acts = [a["action"] for a in kw["extra"]["actions"]]
        self.assertEqual(acts, ["SENTINEL_BLOCK_" + token, "SENTINEL_ANALYZE_" + token])
        self.assertEqual(self.calls, [])            # only offered, not blocked
        ok, ip = ab.use_offer(token)
        self.assertTrue(ok)
        self.assertEqual(ip, PUB)
        self.assertEqual(ab.use_offer(token), (False, "already used"))
        self.assertEqual(ab.use_offer("nope"), (False, "unknown token"))

    def test_internal_alert_only_analyze(self):
        sent = self._send({"id": 8, "sid": 2000009, "signature": "ET SCAN internal", "severity": 1,
                           "src_ip": "192.168.2.5", "dest_ip": "192.168.2.6"})
        kw = sent[0][1]
        self.assertEqual([a["action"][:16] for a in kw["extra"]["actions"]], ["SENTINEL_ANALYZE"])
        self.assertEqual(ab.use_offer(kw["extra"]["token"]), (False, "nothing to block"))

    def test_respects_user_filters(self):
        self.assertEqual(self._offer(want=False), [])

    def test_offer_english_and_viewer_excluded(self):
        ab.save_settings({"auto_severe": False})
        sent = self._offer(self._users("en") + [("v", "viewer", {"ha_on": True, "ha_url": "x"}, "enc")])
        self.assertEqual(len(sent), 1)
        self.assertIn("Block (30 days)", sent[0][1]["extra"]["actions"][0]["title"])
        self.assertEqual(sent[0][1]["extra"]["actions"][1]["title"], "Analyze")

    def test_no_repeat_offer_for_same_ip(self):
        ab.save_settings({"auto_severe": False})
        self._offer()
        ab._recent.clear()
        self.assertEqual(self._offer(), [])

    def test_offer_switch(self):
        ab.save_settings({"offer_ha": False})
        self.assertEqual(self._offer(), [])
        self.assertFalse(ab.ha_takes_over("admin"))

    def test_blocking_off_still_analyze(self):
        ab.save_settings({"enabled": False})
        kw = self._offer()[0][1]
        self.assertEqual([a["action"][:16] for a in kw["extra"]["actions"]], ["SENTINEL_ANALYZE"])

    def test_analyze_once_sends_result(self):
        ab.save_settings({"auto_severe": False})
        token = self._offer()[0][1]["extra"]["token"]
        sent = []
        alert = {"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1, "src_ip": "192.168.2.5",
                 "dest_ip": PUB, "category": "A Network Trojan was detected"}
        ab.set_ai(lambda prompt, **kw: "vysvetleni" if "Czech" in prompt else "explanation")

        def now(kind, fn, *args, **kw):
            fn(*args, **kw)
            return True
        with mock.patch.object(ab.background, "submit", now), \
             mock.patch("sentinel.state_aegis.alert", return_value=alert), \
             mock.patch("sentinel.user_notify._all_users", return_value=self._users()), \
             mock.patch("sentinel.user_notify._current_role", side_effect=lambda u, r: r), \
             mock.patch("sentinel.user_notify._decrypt", return_value="w" * 20), \
             mock.patch("sentinel.user_notify.wants_incident", return_value=True), \
             mock.patch("sentinel.user_notify.send_ha", side_effect=lambda *a, **kw: sent.append((a, kw))):
            self.assertEqual(ab.analyze_offer(token), (True, ""))
            self.assertEqual(ab.analyze_offer(token), (False, "already analyzed"))
        (u, w, title, body), kw = sent[0]
        self.assertEqual(body, "vysvetleni")
        self.assertIn("analýza", title)
        self.assertEqual([a["action"] for a in kw["extra"]["actions"]], ["SENTINEL_BLOCK_" + token])

    def test_generic_ha_skipped_for_admins_only(self):
        from sentinel import user_notify
        s = {"ha_on": True, "ha_url": "http://ha", "email_on": False, "email": ""}
        with mock.patch.object(user_notify, "_all_users", return_value=[("a", "admin", s, "e"), ("v", "viewer", s, "e")]), \
             mock.patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             mock.patch.object(user_notify, "wants_incident", return_value=True), \
             mock.patch.object(user_notify, "_decrypt", return_value="w" * 20):
            got = [u for u, t, _ in user_notify.recipients("incident", "SECURITY", "high", "s", plugin="aegis_ids")]
            self.assertEqual(got, ["v"])
            got = [u for u, t, _ in user_notify.recipients("incident", "SECURITY", "high", "s", plugin="other")]
            self.assertEqual(got, ["a", "v"])


class TestAutoSevere(TestOffers):
    def test_severe_blocked_and_reported_with_unblock(self):
        sent = self._offer()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][1]["comment"], "sentinel-aegis-severe")
        (url, wh, title, body), kw = sent[0]
        self.assertIn("zablokováno", title)
        self.assertIn("automaticky zablokována", body)
        token = kw["extra"]["token"]
        self.assertEqual([a["action"] for a in kw["extra"]["actions"]],
                         ["SENTINEL_ANALYZE_" + token, "SENTINEL_UNBLOCK_" + token])
        self.assertEqual(ab.use_offer(token), (False, "already used"))
        self.assertEqual(ab.active_by_sid(), {2000001: [{"ip": PUB, "until": mock.ANY, "source": "severe"}]})
        self.assertEqual(ab.unblock_offer(token), (True, PUB))
        self.assertTrue(self.calls[-1][0].endswith("/api/mikrotik/unblock"))
        self.assertEqual(ab.unblock_offer(token), (False, "nothing to unblock"))
        self.assertEqual(ab.active_by_sid(), {})

    def test_outbound_non_critical_only_offered(self):
        sent = self._send({"id": 9, "sid": 2009475, "signature": "ET INFO TeamViewer", "severity": 1,
                           "category": "Potential Corporate Privacy Violation",
                           "src_ip": "192.168.2.5", "dest_ip": PUB})
        self.assertEqual(self.calls, [])
        self.assertTrue(sent[0][1]["extra"]["actions"][0]["action"].startswith("SENTINEL_BLOCK_"))

    def test_inbound_attack_blocked(self):
        self._send({"id": 10, "sid": 2025883, "signature": "ET EXPLOIT DVR", "severity": 1,
                    "category": "Attempted Administrator Privilege Gain", "src_ip": PUB, "dest_ip": "192.168.2.253"})
        self.assertEqual(self.calls[0][1]["ip"], PUB)

    def test_already_blocked_not_again(self):
        self._offer()
        ab._recent.clear()
        self._offer()
        self.assertEqual(len(self.calls), 1)


class TestHaRoute(Base):
    def setUp(self):
        super().setUp()
        from flask import Flask
        from sentinel.routes import aegis as r
        app = Flask(__name__)
        svc = mock.MagicMock()
        app.register_blueprint(r.create_blueprint(svc))
        self.c = app.test_client()

    def test_key_required(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {"service_token": "t" * 40, "ha_key": "k" * 32}):
            self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx").status_code, 401)
            self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": "bad"}).status_code, 401)
            r = self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": "k" * 32})
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "unknown token"))
            self.assertEqual(self.c.post("/api/aegis/ha/rm/xxxxxxxxxx", headers={"X-HA-Key": "k" * 32}).status_code, 404)

    def test_no_key_configured_refuses(self):
        self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": ""}).status_code, 401)

    def test_old_unkeyed_path_gone(self):
        self.assertEqual(self.c.post("/api/aegis/block/offer/xxxxxxxxxx").status_code, 404)


class TestNoCycle(unittest.TestCase):
    def test_card_shows_blocks(self):
        src = ''.join(open(_f, encoding='utf-8').read() for _f in __import__('glob').glob(os.path.join(os.path.join(_ROOT, "sentinel", "routes"), 'issues*.py')))
        self.assertIn("aegis_block.active_by_sid()", src)
        self.assertIn("{blocks_html}", src)

    def test_ingest_calls_block_in_background(self):
        src = open(os.path.join(_ROOT, "sentinel", "routes", "aegis.py"), encoding="utf-8").read()
        self.assertIn("aegis_block.process_async(host, new_alerts)", src)


if __name__ == "__main__":
    unittest.main()


class TestCounts(unittest.TestCase):
    def test_one_function_for_ui_and_mqtt(self):
        from sentinel import channels
        root = os.path.join(_ROOT, "sentinel")
        for f in ("routes/system_monitoring.py", "chat_service.py"):
            src = "".join(open(_p, encoding="utf-8").read() for _p in (sorted(__import__("glob").glob(os.path.join(root, "chat_*.py"))) if f == "chat_service.py" else [os.path.join(root, f)]))
            self.assertIn("channels.list_counts(", src, f)
            self.assertNotIn("i.get('channel_type') == 'security'", src, f)
        with mock.patch.object(channels, "issue_list", side_effect=lambda i: i["s"]):
            p = channels.list_counts([{"s": "security"}, {"s": "root"}, {"s": "rt"}, {"s": "maintenance"}], root=False)
        self.assertEqual(p, {"infra": 1, "agent": 0, "root": 0, "rt": 1, "security": 1})

    def test_mqtt_discovery_has_aegis_and_no_increasing_counts(self):
        src = open(os.path.join(_ROOT, "sentinel", "utils.py"), encoding="utf-8").read()
        for k in ("aegis_alerts_24h", "aegis_severe_24h", "aegis_muted_24h", "aegis_blocked", "infra_issues"):
            self.assertIn('"%s"' % k, src)
        self.assertNotIn('"agent_issues", "name": "Agent Issues", "icon": "mdi:server-network", "class": "total_increasing"', src)


class TestSensorBackend(TestRules):
    """Blocking on the bridge of an Aegis sensor when there is no router,
    or when the operator chooses it."""

    def _sensors(self, blocking=True):
        st = {"blocklist": {"enabled": True, "rev": "", "count": 0, "error": ""}} if blocking else {}
        return mock.patch("sentinel.state_aegis.sensors",
                          return_value=[{"host": "sensor-1", "status": st, "last_seen": "x"}])

    def test_sensor_states_pass_on_what_the_sensor_left_out(self):
        st = {"blocklist": {"enabled": True, "rev": "r", "count": 1, "error": "",
                            "skipped": [{"ip": "192.0.2.1", "reason": "default gateway"}, "junk", {"ip": "x" * 200, "reason": "y" * 500}]}}
        with mock.patch("sentinel.state_aegis.sensors", return_value=[{"host": "sensor-1", "status": st, "last_seen": "x"}]):
            out = ab.sensor_states()
        self.assertEqual(out[0]["skipped"][0], {"ip": "192.0.2.1", "reason": "default gateway"})
        self.assertEqual(len(out[0]["skipped"]), 2)                                  # a non-object entry is dropped
        self.assertLessEqual(len(out[0]["skipped"][1]["ip"]), 64); self.assertLessEqual(len(out[0]["skipped"][1]["reason"]), 120)

    def test_no_router_falls_back_to_sensor(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {}, create=True), self._sensors():
            self.assertTrue(ab.configured())
            self.assertEqual(ab.targets(), ["sensor"])
            ok, _ = ab.block(PUB, 30, "ui", user="u")
            self.assertTrue(ok)
            self.assertEqual(self.calls, [], "no router call")
            bl = ab.sensor_blocklist()
            self.assertEqual([i["ip"] for i in bl["items"]], [PUB])
            self.assertGreater(bl["items"][0]["until"], 0)
            # the sensor gets the list while its revision differs, then nothing
            self.assertEqual(ab.sensor_reply({"enabled": True, "rev": "old"}), bl)
            self.assertIsNone(ab.sensor_reply({"enabled": True, "rev": bl["rev"]}))
            self.assertEqual(ab.listing()["items"][0]["target"], "sensor")
            ok, _ = ab.unblock(PUB, "u")
            self.assertTrue(ok)
            self.assertEqual(ab.sensor_blocklist()["items"], [])

    def test_old_or_disabled_sensor_gets_nothing(self):
        self.assertIsNone(ab.sensor_reply(None))
        self.assertIsNone(ab.sensor_reply({"enabled": False, "rev": "x"}))
        with mock.patch.object(config, "AEGIS_BLOCKING", {}, create=True), self._sensors(blocking=False):
            self.assertFalse(ab.configured())

    def test_router_only_backend_keeps_sensor_list_empty(self):
        with self._sensors():
            self.assertEqual(ab.targets(), ["router"], "default backend is the router")
            ab.block(PUB, 30, "ui")
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(ab.sensor_blocklist()["items"], [])

    def test_both_backends(self):
        with self._sensors():
            ab.save_settings({"backend": "both"})
            self.assertEqual(ab.targets(), ["router", "sensor"])
            ab.block(PUB, 0, "ui")
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(ab.sensor_blocklist()["items"], [{"ip": PUB, "until": 0}])
            ab.save_settings({"backend": "nonsense"})
            self.assertEqual(ab.settings()["backend"], "both", "invalid value is ignored")
