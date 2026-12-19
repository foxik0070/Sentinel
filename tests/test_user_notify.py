"""Per-user notifications.

There used to be one Home Assistant for the whole instance and global
category switches — whoever toggled them toggled them for everyone. On top
of that a security incident from an agent arrived in HA twice (two sending
paths) and half of the channels in the settings never sent anything (the
notifier was not called).
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, notifier, state, user_notify  # noqa: E402


class _DB(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        notifier._throttle.clear()

    def tearDown(self):
        state.DB_FILE = self._orig_db
        try:
            os.unlink(self._tmp.name)
        except OSError:
            pass


def _s(**kw):
    s = dict(user_notify.DEFAULTS)
    s.update(kw)
    return user_notify._normalize(s)


class TestFilters(unittest.TestCase):
    def test_categories(self):
        s = _s(categories=["security"])
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "high", "h"))
        self.assertFalse(user_notify.wants_incident(s, "admin", "agent", "high", "h"))

    def test_clusters_and_info_are_infra(self):
        s = _s(categories=["infra"])
        for ch in ("clusters", "info", "general", "INFRA"):
            self.assertTrue(user_notify.wants_incident(s, "admin", ch, "medium", "h"), ch)

    def test_root_admin_and_superadmin(self):
        s = _s(categories=["root"])
        self.assertTrue(user_notify.wants_incident(s, "superadmin", "root", "high", "h"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "root", "high", "h"))

    def test_viewer_gets_nothing(self):
        s = _s(categories=list(user_notify.CATEGORIES))
        self.assertFalse(user_notify.wants_incident(s, "viewer", "security", "critical", "h"))

    def test_minimum_severity(self):
        s = _s(categories=["security"], min_severity="high")
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "medium", "h"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "critical", "h"))

    def test_hosts_and_clusters(self):
        s = _s(categories=["agent"], hosts=["login*", "CLUSTER-A"])
        self.assertTrue(user_notify.wants_incident(s, "admin", "agent", "high", "login1"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "agent", "high", "node7", "cluster-a"))
        self.assertFalse(user_notify.wants_incident(s, "admin", "agent", "high", "node7", "other"))

    def test_quiet_hours_across_midnight(self):
        s = _s(categories=["security"], quiet_from="22:00", quiet_to="07:00", quiet_allow_critical=True)
        night, day = datetime(2026, 12, 3, 23, 30), datetime(2026, 12, 3, 12, 0)
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "high", "h", now=night))
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "critical", "h", now=night))
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "high", "h", now=day))
        s2 = _s(categories=["security"], quiet_from="22:00", quiet_to="07:00", quiet_allow_critical=False)
        self.assertTrue(user_notify.wants_incident(s2, "admin", "security", "critical", "h", now=night),
                        "critical must not get lost even in quiet hours")

    def test_muted_detector(self):
        s = _s(categories=["security"], mute=["security:agent_root_session_monitor"])
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "high", "h",
                                                   plugin="agent_root_session_monitor"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "high", "h",
                                                  plugin="agent_ssh_keys"))

    def test_critical_always_passes(self):
        """Neither a muted detector nor a disabled category may swallow critical."""
        s = _s(categories=[], mute=["security:agent_root_session_monitor"])
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "critical", "h",
                                                  plugin="agent_root_session_monitor"))

    def test_critical_respects_scope_and_visibility(self):
        s = _s(categories=["root"], hosts=["login*"])
        self.assertTrue(user_notify.wants_incident(s, "admin", "root", "critical", "login1"), "admin sees ROOT too")
        self.assertFalse(user_notify.wants_incident(s, "superadmin", "security", "critical", "db1"), "outside the host scope")

    def test_mute_normalisation(self):
        self.assertEqual(_s(mute=["SECURITY:X", "unknown:y", "no-colon"])["mute"], ["security:x"])

    def test_severity_derivation(self):
        self.assertEqual(user_notify.derive_severity("infra", "low"), "low")
        self.assertEqual(user_notify.derive_severity("infra", None, "CRITICAL"), "critical")
        self.assertEqual(user_notify.derive_severity("security"), "high")
        self.assertEqual(user_notify.derive_severity("maintenance", None, "WARNING"), "medium")
        self.assertEqual(user_notify.derive_severity("maintenance", "high", "WARNING"), "high")
        self.assertEqual(user_notify.derive_severity("infra"), "medium")


WH = "sentinel_abcdefgh12345678"


class TestSave(_DB):
    def test_webhook_is_encrypted_and_not_returned(self):
        out = user_notify.save_settings("alice", "admin", {"ha_on": True, "ha_url": "https://ha.example.org",
                                                    "ha_webhook": WH})
        self.assertTrue(out["ha_webhook_set"])
        self.assertNotIn("ha_webhook", out)
        c = sqlite3.connect(self._tmp.name)
        raw = c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username='alice'").fetchone()
        c.close()
        self.assertNotIn(WH, raw[0] + raw[1], "the webhook ID is stored readable in the DB")
        self.assertEqual(user_notify._decrypt(raw[1]), WH)
        self.assertNotIn("ha_webhook", user_notify.load_settings("alice"))

    def test_empty_id_keeps_existing(self):
        base = {"ha_on": True, "ha_url": "https://ha.example.org", "ha_webhook": WH}
        user_notify.save_settings("bob", "admin", base)
        user_notify.save_settings("bob", "admin", {**base, "ha_webhook": ""})
        self.assertTrue(user_notify.load_settings("bob")["ha_webhook_set"])
        user_notify.save_settings("bob", "admin", {**base, "ha_on": False, "ha_webhook_clear": True})
        self.assertFalse(user_notify.load_settings("bob")["ha_webhook_set"])

    def test_ha_without_webhook_rejected(self):
        with self.assertRaises(ValueError):
            user_notify.save_settings("c", "admin", {"ha_on": True, "ha_url": "https://x"})

    def test_bad_id_rejected(self):
        for bad in ("short", "with space 1234567890", "../../api/services/x"):
            with self.assertRaises(ValueError):
                user_notify.save_settings("c", "admin", {"ha_on": True, "ha_url": "https://x", "ha_webhook": bad})

    def test_validation(self):
        self.assertTrue(user_notify.validation_errors({"ha_on": True, "ha_url": "ftp://x"}))
        self.assertTrue(user_notify.validation_errors({"email_on": True, "email": "no-at-sign"}))
        self.assertEqual(user_notify.validation_errors({"email_on": True, "email": "a@example.org"}), [])

    def test_posts_to_webhook_without_token_and_redirects(self):
        with patch.object(user_notify.requests, "post") as post:
            post.return_value.status_code = 200
            user_notify.send_ha("https://ha.example.org/", WH, "T", "B")
        url = post.call_args[0][0]
        kw = post.call_args[1]
        self.assertEqual(url, f"https://ha.example.org/api/webhook/{WH}")
        self.assertNotIn("Authorization", kw["headers"])
        self.assertFalse(kw["allow_redirects"])


class TestDelivery(_DB):
    def _user(self, name, role, **kw):
        base = {"ha_on": True, "ha_url": "https://ha.example.org/" + name,
                "ha_webhook": WH, "categories": ["security"]}
        base.update(kw)
        user_notify.save_settings(name, role, base)

    def test_incident_reaches_everyone_only_once(self):
        self._user("alice", "admin")
        self._user("bob", "admin", categories=["agent"])
        sent = []
        with patch.object(user_notify, "send_ha", side_effect=lambda u, w, ti, bo: sent.append(u)), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("SEC|h|x", "security", "h", "attack")
            notifier.notify("SEC|h|x", "security", "h", "attack")   # throttle
        self.assertEqual(sent, ["https://ha.example.org/alice"], "bob does not want security, alice only once")

    def test_report_only_to_subscribers_by_email(self):
        self._user("alice", "admin", reports=["daily"], email_on=True, email="a@example.org")
        self._user("bob", "admin", reports=[])
        mails, ha = [], []
        with patch.object(user_notify, "send_email", side_effect=lambda a, ti, bo: mails.append(a)), \
             patch.object(user_notify, "send_ha", side_effect=lambda *a: ha.append(a)), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("daily_report", "report", "sentinel", "text", kind="report:daily")
        self.assertEqual(mails, ["a@example.org"])
        self.assertEqual(ha, [], "the report goes by e-mail, not to HA, when e-mail is enabled")

    def test_role_is_checked_on_send(self):
        """Whoever is no longer admin gets nothing, even with stored settings."""
        self._user("alice", "admin")
        sent = []
        with patch.object(user_notify, "send_ha", side_effect=lambda *a: sent.append(a)), \
             patch.object(user_notify, "_current_role", return_value="viewer"), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("SEC|h|y", "security", "h", "attack")
        self.assertEqual(sent, [])


class TestTokenDiscard(_DB):
    def test_old_token_is_deleted_and_ha_disabled_once(self):
        c = sqlite3.connect(self._tmp.name)
        c.execute("INSERT INTO user_notify (username, role, settings, ha_token_enc, updated_at) "
                  "VALUES ('carol','superadmin',?,?,datetime('now'))",
                  ('{"ha_on": true, "ha_url": "https://ha.example.org", "ha_service": "m"}',
                   user_notify._encrypt("OLD-LONG-LIVED-TOKEN")))
        c.commit(); c.close()
        self.assertEqual(user_notify.drop_ha_tokens(), 1)
        s = user_notify.load_settings("carol")
        self.assertFalse(s["ha_on"])
        self.assertFalse(s["ha_webhook_set"])
        self.assertEqual(user_notify.recipients("incident", "security", "critical", "h"), [])
        # second time nothing — a newly entered webhook must not be deleted
        user_notify.save_settings("carol", "superadmin", {**s, "ha_on": True, "ha_webhook": WH})
        self.assertEqual(user_notify.drop_ha_tokens(), 0)
        self.assertTrue(user_notify.load_settings("carol")["ha_webhook_set"])


class TestRemovedChannels(unittest.TestCase):
    def test_not_left_in_code(self):
        src_dir = os.path.join(_ROOT, "sentinel")
        forbidden = ("_send_slack", "_send_pagerduty", "_send_ntfy", "_send_gotify", "_send_matrix",
                    "_send_discord", "_send_telegram", "_send_opsgenie", "_send_grafana_annotation",
                    "send_ha_alert", "send_ha_action", "SLACK_ENABLED", "PAGERDUTY_ENABLED",
                    "WEBHOOK_ENABLED", "HA_ENABLED", "/api/channels/notify")
        hits = []
        for root, _, files in os.walk(src_dir):
            for f in files:
                if not f.endswith((".py", ".js", ".html")) or f.endswith(".min.js"):
                    continue
                with open(os.path.join(root, f), encoding="utf-8", errors="ignore") as fh:
                    content = fh.read()
                hits += [f"{f}: {z}" for z in forbidden if z in content]
        self.assertEqual(hits, [])

    def test_single_sending_path(self):
        src = "\n".join(open(_p, encoding="utf-8").read() for _p in sorted(__import__("glob").glob(os.path.join(_ROOT, "sentinel", "chat_*.py"))))
        section = src[src.index("def _send_notification"):]
        section = section[:section.index("\n    def ", 10)]
        self.assertIn("notifier.notify", section)
        self.assertNotIn("requests.post", section)


if __name__ == "__main__":
    unittest.main()


class TestThreeStates(unittest.TestCase):
    """On / critical only / off — for a category and a detector."""

    def _s(self, **kw):
        return user_notify._normalize({"categories": ["security"], **kw})

    def test_disabled_category_sends_not_even_critical(self):
        s = self._s(categories_off=["infra"])
        self.assertFalse(user_notify.wants_incident(s, "admin", "icinga", "critical", "h"))

    def test_unselected_category_sends_only_critical(self):
        s = self._s()
        self.assertTrue(user_notify.wants_incident(s, "admin", "icinga", "critical", "h"))
        self.assertFalse(user_notify.wants_incident(s, "admin", "icinga", "high", "h"))

    def test_disabled_detector_sends_not_even_critical(self):
        s = self._s(off=["infra:detector_icinga"])
        self.assertFalse(user_notify.wants_incident(s, "admin", "icinga", "critical", "h", plugin="detector_icinga"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "infra", "critical", "h", plugin="system_detector"),
                        "another detector of the same category still sends critical")

    def test_off_takes_precedence_over_critical_only(self):
        s = self._s(mute=["infra:x"], off=["infra:x"])
        self.assertEqual(s["mute"], [])
        self.assertEqual(s["off"], ["infra:x"])

    def test_category_cannot_be_both_on_and_off(self):
        self.assertEqual(self._s(categories_off=["security", "infra"])["categories_off"], ["infra"])


class TestDailyDigest(_DB):
    def setUp(self):
        super().setUp()
        notifier._groups.clear()
        user_notify.save_settings("alice", "admin", {"ha_on": True, "ha_url": "https://ha.example.org",
                                            "ha_webhook": WH, "categories": ["security"],
                                            "digest": ["security:fail2ban_honeypot"]})

    def _notify(self, sev, n=1):
        for i in range(n):
            notifier.notify(f"HP|{sev}|{i}", "security", "sentinel-alert", f"SSH hit {i}",
                            severity=sev, plugin="fail2ban_honeypot")

    def test_regular_goes_to_digest_not_immediately(self):
        immediate = []
        with patch.object(user_notify, "send_ha", side_effect=lambda *a: immediate.append(a)), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 5)
        self.assertEqual(immediate, [])
        c = sqlite3.connect(self._tmp.name)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM notify_digest").fetchone()[0], 5)
        c.close()

    def test_critical_goes_immediately_and_into_digest(self):
        immediate = []
        with patch.object(user_notify, "send_ha", side_effect=lambda *a: immediate.append(a)), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("critical")
        self.assertEqual(len(immediate), 1)

    def test_digest_leaves_as_one_message_and_queue_empties(self):
        with patch.object(user_notify, "send_ha"), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 7)
        delivered = []
        with patch.object(user_notify, "send_ha", side_effect=lambda u, w, ti, bo: delivered.append((ti, bo))):
            self.assertEqual(user_notify.send_digests(), 1)
        self.assertEqual(len(delivered), 1)
        self.assertIn("7 hlášení", delivered[0][0])
        self.assertIn("Honeypot ×7", delivered[0][1])
        self.assertEqual(user_notify.send_digests(), 0, "the queue has been emptied")

    def test_failed_send_stays_in_queue(self):
        with patch.object(user_notify, "send_ha"), \
             patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 2)
        with patch.object(user_notify, "send_ha", side_effect=RuntimeError("HA unavailable")):
            self.assertEqual(user_notify.send_digests(), 0)
        c = sqlite3.connect(self._tmp.name)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM notify_digest").fetchone()[0], 2)
        c.close()

    def test_one_state_per_detector(self):
        s = user_notify._normalize({"digest": ["security:x", "security:y"], "mute": ["security:x"]})
        self.assertEqual(s["digest"], ["security:y"])


class TestMyServers(unittest.TestCase):
    """Rules for own servers take precedence; the others can be limited by severity."""

    def _s(self, **kw):
        base = {"categories": ["security"], "min_severity": "low"}
        base.update(kw)
        return user_notify._normalize(base)

    def test_my_server_own_categories(self):
        s = self._s(servers=[{"pattern": "web-*", "categories": ["infra"], "min_severity": "medium"}])
        self.assertTrue(user_notify.wants_incident(s, "admin", "infra", "medium", "web-01"))
        self.assertFalse(user_notify.wants_incident(s, "admin", "infra", "low", "web-01"), "below the minimum severity")
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "high", "web-01"), "other categories")
        self.assertFalse(user_notify.wants_incident(s, "admin", "infra", "medium", "db-01"), "others: default")

    def test_others_only_from_high(self):
        s = self._s(others_min_severity="high")
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "medium", "db-01"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "high", "db-01"))
        self.assertTrue(user_notify.wants_incident(s, "admin", "infra", "critical", "db-01"), "critical always")

    def test_empty_rule_categories_as_default(self):
        s = self._s(servers=[{"pattern": "web-01", "categories": [], "min_severity": "low"}],
                    others_min_severity="critical")
        self.assertTrue(user_notify.wants_incident(s, "admin", "security", "low", "web-01"))
        self.assertFalse(user_notify.wants_incident(s, "admin", "security", "high", "db-01"))

    def test_maintenance_on_my_server_immediately(self):
        s = self._s(servers=[{"pattern": "web-*", "categories": ["maintenance"]}])
        self.assertTrue(user_notify.wants_incident(s, "admin", "maintenance", "low", "web-02"))
        self.assertFalse(user_notify.wants_digest(s, "admin", "maintenance", "low", "web-02", plugin="x"))

    def test_normalisation(self):
        s = self._s(servers=[{"pattern": "  ", "categories": ["x"]}, {"pattern": "a", "categories": ["nonsense", "infra"],
                    "min_severity": "whatever"}], others_min_severity="bad")
        self.assertEqual(s["servers"], [{"pattern": "a", "categories": ["infra"], "min_severity": "low"}])
        self.assertEqual(s["others_min_severity"], "")
