"""Historie odeslanych notifikaci."""
import base64
import os
import threading
import unittest
from unittest import mock

from sentinel import config, notify_log, state


class TestNotifyLog(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db()

    def tearDown(self):
        log = os.path.splitext(self.tmp.name)[0] + "_notify_log.db"
        state.DB_FILE = self.orig; os.unlink(self.tmp.name)
        if os.path.exists(log):
            os.unlink(log)

    def test_uspech_i_chyba_se_zapisou(self):
        ok = notify_log.obal(lambda t, b: None, "eva", "email", "incident", "infra", "medium")
        ok("Teplota — host1", "Teplota na host1 je 67 °C")
        spatne = notify_log.obal(mock.Mock(side_effect=RuntimeError("SMTP down")), "eva", "email", "digest", "", "")
        with self.assertRaises(RuntimeError):
            spatne("Denní souhrn", "x")
        r = notify_log.vypis()
        self.assertEqual([(x["kind"], x["ok"]) for x in r], [("digest", 0), ("incident", 1)])
        self.assertEqual(r[0]["error"], "SMTP down")
        self.assertEqual(r[1]["title"], "Teplota — host1")

    def test_admin_vidi_jen_sebe_a_instanci(self):
        for u in ("eva", "bob", "*"):
            notify_log.zapis(u, "email", "incident", "infra", "low", "t-" + u, "b", True)
        self.assertEqual({x["username"] for x in notify_log.vypis("eva")}, {"eva", "*"})
        self.assertEqual(len(notify_log.vypis(None)), 3)
        self.assertEqual(len(notify_log.vypis(None, jen_chyby=True)), 0)

    def test_notifier_zaznamena_osobni_cil(self):
        from sentinel import notifier, user_notify
        odeslano = []
        cil = ("eva", "email", lambda t, b: odeslano.append(t))
        with mock.patch.object(user_notify, "prijemci", return_value=[cil]), \
             mock.patch.object(user_notify, "do_souhrnu"), \
             mock.patch.object(notifier, "_posli_cili", side_effect=lambda c, fn, t, b, s: fn(t, b) or True):
            notifier.notify("K|host1|x", "infra", "host1", "System reboot required.", severity="medium",
                            title="Restart — host1")
        self.assertEqual(odeslano, ["Restart — host1"])
        self.assertEqual(notify_log.vypis("eva")[0]["target"], "email")
