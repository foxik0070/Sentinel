"""Korelace cizi casove osy utoku proti zaznamum Sentinelu.

Hlida se hlavne to, co by tise znehodnotilo vysledek: ze se neprehlednou
indikatory, ze se soukroma adresa nevydava za utocnika a ze indikator
BEZ SHODY je v odpovedi videt — prave ten je zajimavy, protoze znamena
mezeru v pokryti.
"""
import os
import sqlite3
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import timeline_match as correlate


class TestIndikatory(unittest.TestCase):

    def test_adresy_a_soukrome_zvlast(self):
        i = correlate.indikatory("utok z 203.0.113.5 na 10.48.2.1 a 192.168.1.9")
        self.assertIn('203.0.113.5', i['adresy'])
        self.assertNotIn('10.48.2.1', i['adresy'])
        self.assertIn('10.48.2.1', i['soukrome_adresy'])
        self.assertIn('192.168.1.9', i['soukrome_adresy'])

    def test_neplatna_adresa_se_zahodi(self):
        i = correlate.indikatory("999.1.1.1 a 203.0.113.7")
        self.assertEqual(i['adresy'], ['203.0.113.7'])

    def test_otisk_klice(self):
        i = correlate.indikatory("key SHA256:7Thgiw4Fhq/bociVHo06QNpMKvEmkAac9+VhpUc1Cqw")
        self.assertEqual(len(i['klice']), 1)

    def test_ucty(self):
        i = correlate.indikatory("Invalid user admin from 203.0.113.5\nFailed password for root")
        self.assertIn('admin', i['ucty'])
        self.assertIn('root', i['ucty'])

    def test_casy_iso_syslog_epocha(self):
        i = correlate.indikatory(
            "2026-12-01T10:00:00 neco\nDec  1 11:30:00 uzel sshd\n1764579600", rok=2026)
        self.assertTrue(any(c.startswith('2026-12-01T10:00') for c in i['casy']))
        self.assertTrue(any(c.startswith('2026-12-01T11:30') for c in i['casy']))
        self.assertTrue(len(i['casy']) >= 3)

    def test_porty(self):
        i = correlate.indikatory("from 203.0.113.5 port 22 ssh2")
        self.assertIn('22', i['porty'])

    def test_soubory_nejsou_hostnames(self):
        i = correlate.indikatory("v /var/log/secure.log a config.yaml")
        self.assertNotIn('secure.log', i['hosty'])

    def test_strop_na_pocet(self):
        text = " ".join("203.0.113.%d" % n for n in range(1, 200))
        i = correlate.indikatory(text)
        self.assertLessEqual(len(i['adresy']), correlate.MAX_INDIKATORU)

    def test_prilis_dlouhy_vstup_se_pozna(self):
        i = correlate.indikatory("x" * (correlate.MAX_ZNAKU + 10))
        self.assertTrue(i['zkraceno'])

    def test_prazdny_vstup(self):
        i = correlate.indikatory("")
        self.assertEqual(i['adresy'], [])
        self.assertFalse(i['zkraceno'])


def _db():
    """Databaze s tabulkami, ze kterych korelace cte."""
    c = sqlite3.connect(':memory:')
    c.execute("CREATE TABLE root_audit (id INTEGER PRIMARY KEY, server TEXT, ip TEXT,"
              " connected_at TEXT, disconnected_at TEXT, is_active INT, last_seen TEXT,"
              " tty TEXT, origin TEXT)")
    c.execute("CREATE TABLE api_audit (id INTEGER PRIMARY KEY, ts TEXT, method TEXT,"
              " path TEXT, status INT, ip TEXT, username TEXT, key_ref TEXT,"
              " user_agent TEXT, ms INT)")
    c.execute("CREATE TABLE problems (key TEXT, host TEXT, last_line TEXT, last_seen TEXT)")
    c.execute("CREATE TABLE issue_history (id INTEGER PRIMARY KEY, key TEXT, host TEXT,"
              " last_line TEXT, first_seen TEXT, last_seen TEXT, resolved_at TEXT)")
    c.execute("CREATE TABLE user_audit (username TEXT, auth_source TEXT, first_seen TEXT,"
              " last_login TEXT, last_ip TEXT, login_count INT, online_seconds INT)")
    c.execute("CREATE TABLE ai_sessions (id INTEGER PRIMARY KEY, host TEXT, username TEXT,"
              " tool TEXT, category TEXT, model TEXT, pid INT, cwd TEXT, cmdline TEXT,"
              " remote TEXT, started_at TEXT)")
    return c


class TestKorelace(unittest.TestCase):

    def setUp(self):
        self.c = _db()

    def test_adresa_nalezena_v_root_auditu(self):
        self.c.execute("INSERT INTO root_audit (server, ip, connected_at, tty, origin)"
                       " VALUES ('uzel1','203.0.113.5','2026-12-01T10:00:00+00:00','pts/0','ssh')")
        v = correlate.koreluj("utok z 203.0.113.5", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 1)
        self.assertEqual(v['shody'][0]['hodnota'], '203.0.113.5')
        self.assertEqual(v['shody'][0]['nalezy'][0]['kde'], 'root_audit')

    def test_adresa_nalezena_v_textu_hlaseni(self):
        """Detektory maji adresu casto jen v textu, ne ve vlastnim sloupci."""
        self.c.execute("INSERT INTO problems (key, host, last_line, last_seen)"
                       " VALUES ('SEC|X','CLUSTER-A','[1 IP] Top: 203.0.113.9(10)','2026-12-01')")
        v = correlate.koreluj("203.0.113.9 utocil", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 1)

    def test_adresa_bez_shody_je_v_odpovedi(self):
        """Mezera v pokryti je to zajimave zjisteni."""
        v = correlate.koreluj("utok z 203.0.113.250", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 0)
        self.assertEqual(v['souhrn']['bez_shody'], 1)
        self.assertEqual(v['bez_shody'][0]['hodnota'], '203.0.113.250')

    def test_soukroma_adresa_se_oznaci_poznamkou(self):
        self.c.execute("INSERT INTO root_audit (server, ip, connected_at)"
                       " VALUES ('uzel1','10.0.0.2','2026-12-01T10:00:00+00:00')")
        v = correlate.koreluj("10.0.0.2 v hlaseni", conn=self.c)
        s = [x for x in v['shody'] if x['typ'] == 'soukromá adresa']
        self.assertEqual(len(s), 1)
        self.assertIn('NAT', s[0]['poznamka'])

    def test_soukroma_adresa_bez_shody_se_nehlasi_jako_mezera(self):
        v = correlate.koreluj("10.99.99.99", conn=self.c)
        self.assertEqual(v['souhrn']['bez_shody'], 0)

    def test_ucet_nalezen_v_ai_sezenich(self):
        self.c.execute("INSERT INTO ai_sessions (host, username, tool, cmdline, started_at)"
                       " VALUES ('uzel1','podezrely','nastroj','prikaz','2026-12-01')")
        v = correlate.koreluj("Invalid user podezrely from 203.0.113.5", conn=self.c)
        u = [x for x in v['shody'] if x['typ'] == 'účet']
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0]['nalezy'][0]['kde'], 'ai_sessions')

    def test_casove_okno_najde_soucasne_udalosti(self):
        self.c.execute("INSERT INTO issue_history (key, host, last_line, first_seen)"
                       " VALUES ('AGENT|x','uzel1','neco se stalo','2026-12-01T10:05:00+00:00')")
        v = correlate.koreluj("2026-12-01T10:00:00 utok", okno_minut=30, conn=self.c)
        self.assertEqual(len(v['casova_okna']), 1)
        self.assertEqual(v['casova_okna'][0]['nalezy'][0]['kde'], 'issue_history')

    def test_mimo_okno_se_nenajde(self):
        self.c.execute("INSERT INTO issue_history (key, host, last_line, first_seen)"
                       " VALUES ('AGENT|x','uzel1','neco','2026-12-01T20:00:00+00:00')")
        v = correlate.koreluj("2026-12-01T10:00:00 utok", okno_minut=30, conn=self.c)
        self.assertEqual(v['casova_okna'], [])

    def test_chybejici_tabulka_nespadne(self):
        """Na starsi instalaci nemusi byt vsechny tabulky."""
        c = sqlite3.connect(':memory:')
        v = correlate.koreluj("203.0.113.5", conn=c)
        self.assertEqual(v['souhrn']['bez_shody'], 1)

    def test_apostrof_ve_vstupu_neublizi(self):
        v = correlate.koreluj("user ' OR 1=1 -- from 203.0.113.5", conn=self.c)
        self.assertIsInstance(v['shody'], list)


if __name__ == '__main__':
    unittest.main()
