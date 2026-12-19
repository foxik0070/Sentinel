"""Human detector names, digests in the user's language, ignored findings."""
import base64
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import finding_text as nt, plugin_manager, state, state_issues, user_notify


class Names(unittest.TestCase):
    def test_dictionary_and_readable_id(self):
        self.assertEqual(nt.detector_name("agent_ssd_wearout_monitor", "cs"), "Opotřebení a sektory disku")
        self.assertEqual(nt.detector_name("agent_ssd_wearout_monitor", "en"), "Disk wear and sectors")
        self.assertEqual(nt.detector_name("detector_something_new", "cs"), "Something new")

    def test_detector_carries_name_and_texts(self):
        class D:
            name = "detector_x"
            display_name = {"cs": "Vlastní", "en": "Own"}
            def popis(self, message, lang):
                return ("CZ:" if lang == "cs" else "EN:") + message
        with mock.patch.object(plugin_manager, "active_plugins", [(None, D())]):
            self.assertEqual(nt.detector_name("detector_x", "en"), "Own")
            self.assertEqual(nt.text("hello", "cs", plugin="detector_x"), "CZ:hello")

    def test_describe_is_used(self):
        """Detectors name the method describe(); popis() is only the old name."""
        class D:
            name = "detector_y"
            def describe(self, message, lang):
                return ("CZ:" if lang == "cs" else "EN:") + message
        with mock.patch.object(plugin_manager, "active_plugins", [(None, D())]):
            self.assertEqual(nt.text("hi", "en", plugin="detector_y"), "EN:hi")
            self.assertEqual(nt.text("hi", "cs", plugin="detector_y"), "CZ:hi")


class Db(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()
        state_issues._invalidate_ignored()
        state_issues._ignored_hit_ts.clear()

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name); state_issues._invalidate_ignored()

    def _user(self, u, lang, digest=True):
        s = {"categories": ["security"], "lang": lang, "email_on": True, "email": "%s@example.org" % u,
             "digest": ["agent:agent_x"] if digest else []}
        c = sqlite3.connect(self.tmp.name)
        import json
        c.execute("INSERT INTO user_notify (username, role, settings, ha_token_enc) VALUES (?,?,?,'')", (u, "admin", json.dumps(s)))
        c.commit(); c.close()

    def test_digest_in_user_language(self):
        self._user("eva", "cs"); self._user("bob", "en")
        loc = lambda lang: ("T-" + lang, "B-" + lang)
        with mock.patch.object(user_notify, "_current_role", return_value="admin"):
            user_notify.add_to_digest("agent", "medium", "h", "", "agent_x", "T", "B", lok=loc)
        c = sqlite3.connect(self.tmp.name)
        self.assertEqual(dict(c.execute("SELECT username, body FROM notify_digest").fetchall()), {"eva": "B-cs", "bob": "B-en"})
        c.close()
        sent = {}
        with mock.patch.object(user_notify, "send_email", side_effect=lambda a, t, b: sent.setdefault(a, t)):
            user_notify.send_digests()
        self.assertIn("Denní souhrn", sent["eva@example.org"])
        self.assertIn("Daily digest", sent["bob@example.org"])

    def test_ignored_hit_and_reminder(self):
        state.add_ignored("AGENT|rpi|agent_ssd_wearout_monitor", "tester")
        c = sqlite3.connect(self.tmp.name)
        c.execute("UPDATE ignored_issues SET created_at=?", ((datetime.now(timezone.utc) - timedelta(days=40)).strftime("%Y-%m-%d %H:%M:%S"),))
        c.commit(); c.close()
        self.assertFalse(state.save_problem("AGENT|rpi|agent_ssd_wearout_monitor",
                                            {"last_line": "Drive '/dev/sda' reports failing sectors: 2 pending sectors. Back up"}))
        r = state.list_ignored()[0]
        self.assertTrue(r["last_hit"]) ; self.assertEqual(r["hits"], 1)
        self.assertIn("pending sectors", r["last_line"])
        self._user("eva", "cs", digest=False)
        sent = {}
        with mock.patch.object(user_notify, "_current_role", return_value="admin"), \
             mock.patch.object(user_notify, "send_email", side_effect=lambda a, t, b: sent.setdefault(a, (t, b))):
            self.assertEqual(user_notify.remind_ignored(), 1)
        t, b = sent["eva@example.org"]
        self.assertIn("Ignorované a stále hlášené: 1", t)
        self.assertIn("Opotřebení a sektory disku · rpi", b)


class UnignoreTest(unittest.TestCase):
    def test_delete_removes_from_db(self):
        from tests.test_routes import _create_test_app
        from sentinel import config
        orig = state.DB_FILE
        app, tmp = _create_test_app()
        try:
            state_issues._invalidate_ignored()
            state.add_ignored("K|h|p", "x")
            app.sentinel_service.ignored_issues = {"K|h|p"}
            cl = app.test_client()
            hdr = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
            r = cl.delete("/api/ignored/" + base64.b64encode(b"K|h|p").decode(), headers=hdr)
            self.assertEqual(r.status_code, 200)
            self.assertFalse(state.is_ignored("K|h|p"))
            self.assertEqual(state.list_ignored(), [])
        finally:
            state.DB_FILE = orig; os.unlink(tmp); state_issues._invalidate_ignored()


if __name__ == "__main__":
    unittest.main()
