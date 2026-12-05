"""Stav agenta musi odpovidat skutecnosti, ne byt nastavovan natvrdo.

Drive bezelo vlakno, ktere periodicky nastavovalo vybranym agentum podle
JMENA ONLINE, i kdyz od nich nic neprislo. Odesilatel tak mohl byt uplne
nedostupny a v UI pritom svitil jako zivy.

Druha cast: vetev pro chybejici hostname nebo token v ingestu nelogovala,
takze o odmitnutych hlasenich nebyla v aplikaci ani radka.
"""
import os
import re
import unittest

from tests.test_routes import _create_test_app

from sentinel import state

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "sentinel")


def _read(rel):
    with open(os.path.join(_SRC, rel), encoding="utf-8") as f:
        return f.read()


class TestZadneNatvrdoOnline(unittest.TestCase):
    def test_vlakno_na_udrzbu_heartbeatu_neexistuje(self):
        """Hlidame kod, ne zminku — v souboru zustava poznamka proc je pryc."""
        src = _read("state_agents.py")
        self.assertNotIn("def agent_heartbeat_maintenance_loop", src,
                         "vlakno, ktere drzelo sentinel-alert ONLINE, se vratilo")
        self.assertNotIn("Agent-Heartbeat-Maintenance", src,
                         "vlakno se znovu spousti")

    def test_nikde_se_nenastavuje_online_podle_jmena_hosta(self):
        """Stav nesmi zaviset na tom, jak se agent jmenuje."""
        for rel in ("state_agents.py", "state_base.py"):
            src = _read(rel)
            for m in re.finditer(r"UPDATE agents SET[^\"']*status\s*=\s*'ONLINE'",
                                 src):
                okno = src[max(0, m.start() - 400):m.start()]
                self.assertNotIn("sentinel-alert", okno,
                                 f"{rel}: ONLINE se nastavuje podle jmena hosta")


class TestIngestLogujeOdmitnuti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except Exception:
            pass

    def test_prazdny_token_vraci_401_a_loguje(self):
        with self.assertLogs(level="WARNING") as zapis:
            r = self.client.post("/api/v1/agent/ingest",
                                 json={"hostname": "sentinel-alert"},
                                 headers={"Authorization": "Bearer "})
        self.assertEqual(r.status_code, 401)
        self.assertTrue(
            any("sentinel-alert" in z for z in zapis.output),
            f"odmitnuti se nezalogovalo: {zapis.output}")

    def test_prazdny_hostname_vraci_401_a_loguje(self):
        with self.assertLogs(level="WARNING") as zapis:
            r = self.client.post("/api/v1/agent/ingest",
                                 json={"hostname": ""},
                                 headers={"Authorization": "Bearer nejaky-token"})
        self.assertEqual(r.status_code, 401)
        self.assertTrue(zapis.output, "odmitnuti se nezalogovalo")

    def test_odmitnuty_ingest_nezvedne_last_seen(self):
        """Jadro problemu: odmitnute hlaseni nesmi agenta oznacit za zivy."""
        state.register_new_agent("pokusny-agent", "spravny-token")
        conn = state._get_conn()
        try:
            conn.execute(
                "UPDATE agents SET last_seen='2020-01-01T00:00:00+00:00',"
                " status='OFFLINE' WHERE hostname='pokusny-agent'")
            conn.commit()
        finally:
            conn.close()

        self.client.post("/api/v1/agent/ingest",
                         json={"hostname": "pokusny-agent"},
                         headers={"Authorization": "Bearer spatny-token"})

        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT last_seen, status FROM agents WHERE hostname=?",
                ("pokusny-agent",)).fetchone()
        finally:
            conn.close()
        self.assertTrue(str(row[0]).startswith("2020-01-01"),
                        f"last_seen se zmenil po odmitnutem ingestu: {row[0]}")
        self.assertEqual(row[1], "OFFLINE")


if __name__ == "__main__":
    unittest.main()
