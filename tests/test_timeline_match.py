"""Correlating a foreign attack timeline against Sentinel records.

The tests mainly guard what would silently spoil the result: that indicators
are not missed, that a private address does not pass for an attacker and that
an indicator WITHOUT A MATCH is visible in the response — that one is the
interesting one, because it means a gap in coverage.
"""
import os
import sqlite3
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import timeline_match as correlate


class TestIndicators(unittest.TestCase):

    def test_addresses_and_private_separately(self):
        i = correlate.extract_indicators("attack from 203.0.113.5 on 10.48.2.1 and 192.168.1.9")
        self.assertIn('203.0.113.5', i['adresy'])
        self.assertNotIn('10.48.2.1', i['adresy'])
        self.assertIn('10.48.2.1', i['soukrome_adresy'])
        self.assertIn('192.168.1.9', i['soukrome_adresy'])

    def test_invalid_address_is_dropped(self):
        i = correlate.extract_indicators("999.1.1.1 and 203.0.113.7")
        self.assertEqual(i['adresy'], ['203.0.113.7'])

    def test_key_fingerprint(self):
        i = correlate.extract_indicators("key SHA256:7Thgiw4Fhq/bociVHo06QNpMKvEmkAac9+VhpUc1Cqw")
        self.assertEqual(len(i['klice']), 1)

    def test_accounts(self):
        i = correlate.extract_indicators("Invalid user admin from 203.0.113.5\nFailed password for root")
        self.assertIn('admin', i['ucty'])
        self.assertIn('root', i['ucty'])

    def test_times_iso_syslog_epoch(self):
        i = correlate.extract_indicators(
            "2026-12-01T10:00:00 something\nDec  1 11:30:00 node sshd\n1764579600", year=2026)
        self.assertTrue(any(c.startswith('2026-12-01T10:00') for c in i['casy']))
        self.assertTrue(any(c.startswith('2026-12-01T11:30') for c in i['casy']))
        self.assertTrue(len(i['casy']) >= 3)

    def test_ports(self):
        i = correlate.extract_indicators("from 203.0.113.5 port 22 ssh2")
        self.assertIn('22', i['porty'])

    def test_files_are_not_hostnames(self):
        i = correlate.extract_indicators("in /var/log/secure.log and config.yaml")
        self.assertNotIn('secure.log', i['hosty'])

    def test_count_cap(self):
        text = " ".join("203.0.113.%d" % n for n in range(1, 200))
        i = correlate.extract_indicators(text)
        self.assertLessEqual(len(i['adresy']), correlate.MAX_INDICATORS)

    def test_too_long_input_is_detected(self):
        i = correlate.extract_indicators("x" * (correlate.MAX_CHARS + 10))
        self.assertTrue(i['zkraceno'])

    def test_empty_input(self):
        i = correlate.extract_indicators("")
        self.assertEqual(i['adresy'], [])
        self.assertFalse(i['zkraceno'])


def _db():
    """A database with the tables the correlation reads from."""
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


class TestCorrelation(unittest.TestCase):

    def setUp(self):
        self.c = _db()

    def test_address_found_in_root_audit(self):
        self.c.execute("INSERT INTO root_audit (server, ip, connected_at, tty, origin)"
                       " VALUES ('node1','203.0.113.5','2026-12-01T10:00:00+00:00','pts/0','ssh')")
        v = correlate.correlate("attack from 203.0.113.5", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 1)
        self.assertEqual(v['shody'][0]['hodnota'], '203.0.113.5')
        self.assertEqual(v['shody'][0]['nalezy'][0]['kde'], 'root_audit')

    def test_address_found_in_report_text(self):
        """Detectors often have the address only in the text, not in a column of its own."""
        self.c.execute("INSERT INTO problems (key, host, last_line, last_seen)"
                       " VALUES ('SEC|X','CLUSTER-A','[1 IP] Top: 203.0.113.9(10)','2026-12-01')")
        v = correlate.correlate("203.0.113.9 attacked", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 1)

    def test_unmatched_address_is_in_response(self):
        """A gap in coverage is the interesting finding."""
        v = correlate.correlate("attack from 203.0.113.250", conn=self.c)
        self.assertEqual(v['souhrn']['se_shodou'], 0)
        self.assertEqual(v['souhrn']['bez_shody'], 1)
        self.assertEqual(v['bez_shody'][0]['hodnota'], '203.0.113.250')

    def test_private_address_gets_a_note(self):
        self.c.execute("INSERT INTO root_audit (server, ip, connected_at)"
                       " VALUES ('node1','10.0.0.2','2026-12-01T10:00:00+00:00')")
        v = correlate.correlate("10.0.0.2 in the report", conn=self.c)
        s = [x for x in v['shody'] if x['typ'] == 'soukromá adresa']
        self.assertEqual(len(s), 1)
        self.assertIn('NAT', s[0]['poznamka'])

    def test_unmatched_private_address_is_not_a_gap(self):
        v = correlate.correlate("10.99.99.99", conn=self.c)
        self.assertEqual(v['souhrn']['bez_shody'], 0)

    def test_account_found_in_ai_sessions(self):
        self.c.execute("INSERT INTO ai_sessions (host, username, tool, cmdline, started_at)"
                       " VALUES ('node1','suspect','tool','command','2026-12-01')")
        v = correlate.correlate("Invalid user suspect from 203.0.113.5", conn=self.c)
        u = [x for x in v['shody'] if x['typ'] == 'účet']
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0]['nalezy'][0]['kde'], 'ai_sessions')

    def test_time_window_finds_concurrent_events(self):
        self.c.execute("INSERT INTO issue_history (key, host, last_line, first_seen)"
                       " VALUES ('AGENT|x','node1','something happened','2026-12-01T10:05:00+00:00')")
        v = correlate.correlate("2026-12-01T10:00:00 attack", window_minutes=30, conn=self.c)
        self.assertEqual(len(v['casova_okna']), 1)
        self.assertEqual(v['casova_okna'][0]['nalezy'][0]['kde'], 'issue_history')

    def test_outside_window_not_found(self):
        self.c.execute("INSERT INTO issue_history (key, host, last_line, first_seen)"
                       " VALUES ('AGENT|x','node1','something','2026-12-01T20:00:00+00:00')")
        v = correlate.correlate("2026-12-01T10:00:00 attack", window_minutes=30, conn=self.c)
        self.assertEqual(v['casova_okna'], [])

    def test_missing_table_does_not_crash(self):
        """An older installation may not have all tables."""
        c = sqlite3.connect(':memory:')
        v = correlate.correlate("203.0.113.5", conn=c)
        self.assertEqual(v['souhrn']['bez_shody'], 1)

    def test_apostrophe_in_input_is_harmless(self):
        v = correlate.correlate("user ' OR 1=1 -- from 203.0.113.5", conn=self.c)
        self.assertIsInstance(v['shody'], list)


if __name__ == '__main__':
    unittest.main()
