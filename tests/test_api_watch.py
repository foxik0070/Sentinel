"""Sledovane cesty, udaje a zaznamy v auditu API.

Overuje se hlavne to, co by se tise rozbilo: ze se nic nevyhodnocuje bez
zapnuti, ze porovnani je presne (ne podretezcem), ze se pristupovy udaj
nikdy neukladá, a ze volajici nepozna rozdil proti bezne odpovedi.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import api_guard, state_audit, state_base  # noqa: E402

_sqlite = state_base.sqlite3


def _cfg(**kw):
    z = {"enabled": True, "paths": [], "link_paths": [], "credentials": [],
         "records": []}
    z.update(kw)
    return mock.patch.object(api_guard.config, "API_WATCH", z, create=True)


class TestVychoziStav(unittest.TestCase):
    def test_vypnuto_nic_nevyhodnocuje(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False, "paths": ["/x"]}, create=True):
            self.assertFalse(api_guard.zapnuto())
            self.assertIsNone(api_guard.v_ceste("/x"))

    def test_chybejici_konfigurace_nepada(self):
        """Bez konfigurace se pouziji vygenerovane hodnoty, nic nepada."""
        with mock.patch.object(api_guard.config, "API_WATCH", None, create=True), \
             mock.patch("sentinel.state.get_setting", lambda k, d=None: None), \
             mock.patch("sentinel.state.set_setting", lambda k, v: None):
            api_guard._vygenerovane = None
            self.assertTrue(api_guard.zapnuto())
            self.assertIsNone(api_guard.v_ceste("/urcite/nic/takoveho"))
            self.assertFalse(api_guard.je_sledovany_udaj("x"))
        api_guard._vygenerovane = None

    def test_v_kodu_nejsou_zadne_hodnoty(self):
        """V repozitari nesmi byt zadna konkretni hodnota.

        Vychozi seznamy jsou prazdne; co se nenastavi, instalace si
        vygeneruje sama, takze hodnoty jsou pro kazdou jine.
        """
        cfg = open(os.path.join(_ROOT, "sentinel", "config.py"),
                   encoding="utf-8").read()
        i = cfg.index("API_WATCH: dict")
        usek = cfg[i:i + 220]
        self.assertIn('"paths": []', usek)
        self.assertIn('"credentials": []', usek)
        self.assertIn('"records": []', usek)

    def test_vychozi_stav_je_zapnuto(self):
        """Hodnoty se umi vygenerovat samy, takze to funguje i bez configu."""
        with mock.patch.object(api_guard.config, "API_WATCH", {}, create=True):
            self.assertTrue(api_guard.zapnuto())
        with mock.patch.object(api_guard.config, "API_WATCH", None, create=True):
            self.assertTrue(api_guard.zapnuto())


class TestCesty(unittest.TestCase):
    def test_presna_shoda(self):
        with _cfg(paths=["/api/x/y"]):
            self.assertEqual(api_guard.v_ceste("/api/x/y"), ("cesta", "/api/x/y"))

    def test_lomitko_na_konci_nevadi(self):
        with _cfg(paths=["/api/x/y"]):
            self.assertIsNotNone(api_guard.v_ceste("/api/x/y/"))

    def test_bez_uvodniho_lomitka_v_konfiguraci(self):
        with _cfg(paths=["api/x"]):
            self.assertIsNotNone(api_guard.v_ceste("/api/x"))

    def test_podobna_cesta_neprojde(self):
        """Porovnani musi byt presne, jinak hlasi omyly."""
        with _cfg(paths=["/api/x"]):
            self.assertIsNone(api_guard.v_ceste("/api/xy"))
            self.assertIsNone(api_guard.v_ceste("/api/x/dalsi"))

    def test_dotaz_v_url_nevadi(self):
        with _cfg(paths=["/api/x"]):
            self.assertIsNotNone(api_guard.v_ceste("/api/x?a=1"))

    def test_odkazova_cesta_ma_vlastni_druh(self):
        with _cfg(link_paths=["/hook/abc"]):
            self.assertEqual(api_guard.v_ceste("/hook/abc")[0], "odkaz")


class TestZaznamy(unittest.TestCase):
    def test_zaznam_v_ceste(self):
        with _cfg(records=["cn999"]):
            self.assertEqual(api_guard.v_ceste("/api/agents/cn999"), ("zaznam", "cn999"))

    def test_zaznam_se_neshoduje_podretezcem(self):
        """`cn1` nesmi chytit `cn11` — jinak past hlasi omyly."""
        with _cfg(records=["cn1"]):
            self.assertIsNone(api_guard.v_ceste("/api/agents/cn11"))
            self.assertIsNotNone(api_guard.v_ceste("/api/agents/cn1"))

    def test_skryti_z_vypisu(self):
        polozky = [{"hostname": "a"}, {"hostname": "skryty"}, {"hostname": "b"}]
        with _cfg(records=["skryty"]):
            vysledek = api_guard.skryj_zaznamy(polozky)
        self.assertEqual([p["hostname"] for p in vysledek], ["a", "b"])

    def test_skryti_vypnute_nic_nemeni(self):
        polozky = [{"hostname": "skryty"}]
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False, "records": ["skryty"]}, create=True):
            self.assertEqual(api_guard.skryj_zaznamy(polozky), polozky)


class TestUdaje(unittest.TestCase):
    def test_shoda_udaje(self):
        with _cfg(credentials=["tajny-udaj"]):
            self.assertTrue(api_guard.je_sledovany_udaj("tajny-udaj"))
            self.assertFalse(api_guard.je_sledovany_udaj("jiny"))

    def test_porovnava_se_pres_hash(self):
        """Hodnota nema lezet v pameti v plaintextu dele, nez musi."""
        import inspect
        src = inspect.getsource(api_guard.je_sledovany_udaj)
        self.assertIn("_odkaz", src)

    def test_prazdny_udaj(self):
        with _cfg(credentials=["x"]):
            self.assertFalse(api_guard.je_sledovany_udaj(""))
            self.assertFalse(api_guard.je_sledovany_udaj(None))


class TestAudit(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = _sqlite.connect(self.db)
        conn.execute("""CREATE TABLE api_audit
                        (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
                         method TEXT, path TEXT, status INTEGER, ip TEXT,
                         username TEXT, key_ref TEXT, user_agent TEXT, ms INTEGER)""")
        conn.commit()
        conn.close()
        self._orig = state_audit._get_conn
        state_audit._get_conn = lambda: _sqlite.connect(self.db)

    def tearDown(self):
        state_audit._get_conn = self._orig
        try:
            os.unlink(self.db)
        except OSError:
            pass

    def test_zapis_a_cteni(self):
        state_audit.log_api_call("GET", "/api/x", 200, ip="192.0.2.1",
                                 username="u", key_ref="abc", ms=12)
        radky = state_audit.posledni()
        self.assertEqual(len(radky), 1)
        self.assertEqual(radky[0]["path"], "/api/x")
        self.assertEqual(radky[0]["status"], 200)

    def test_odkaz_na_klic_neni_klic(self):
        """Pristupovy udaj nema lezet na vice mistech, nez je nezbytne."""
        klic = "velmi-tajny-klic"
        odkaz = state_audit.odkaz_na_klic(klic)
        self.assertNotIn(klic, odkaz)
        self.assertEqual(len(odkaz), 12)
        self.assertEqual(odkaz, state_audit.odkaz_na_klic(klic))

    def test_odkaz_prazdneho_klice(self):
        self.assertEqual(state_audit.odkaz_na_klic(""), "")
        self.assertEqual(state_audit.odkaz_na_klic(None), "")

    def test_selhani_zapisu_nepada(self):
        """Porucha auditu nesmi zpusobit chybu odpovedi."""
        state_audit._get_conn = lambda: (_ for _ in ()).throw(RuntimeError("db"))
        state_audit.log_api_call("GET", "/api/x", 200)

    def test_jen_chyby(self):
        state_audit.log_api_call("GET", "/api/ok", 200)
        state_audit.log_api_call("GET", "/api/ne", 401)
        self.assertEqual(len(state_audit.posledni(jen_chyby=True)), 1)

    def test_filtr_podle_adresy(self):
        state_audit.log_api_call("GET", "/a", 200, ip="192.0.2.1")
        state_audit.log_api_call("GET", "/b", 200, ip="192.0.2.2")
        self.assertEqual(len(state_audit.posledni(ip="192.0.2.1")), 1)

    def test_podezrele_odmitnuta_autentizace(self):
        for _ in range(12):
            state_audit.log_api_call("GET", "/api/x", 401, ip="192.0.2.5")
        with mock.patch.object(state_audit.config, "API_AUDIT_AUTH_FAILS", 10,
                               create=True):
            v = state_audit.podezrele(hodin=1)
        self.assertTrue(any(x["ip"] == "192.0.2.5" for x in v["odmitnuta_autentizace"]))

    def test_podezrele_hadani_cest(self):
        for i in range(25):
            state_audit.log_api_call("GET", "/api/neni%d" % i, 404, ip="192.0.2.6")
        with mock.patch.object(state_audit.config, "API_AUDIT_PROBE_PATHS", 20,
                               create=True):
            v = state_audit.podezrele(hodin=1)
        self.assertTrue(any(x["ip"] == "192.0.2.6" for x in v["hadani_cest"]))

    def test_podezrele_nic_pri_normalnim_provozu(self):
        state_audit.log_api_call("GET", "/api/x", 200, ip="192.0.2.7")
        v = state_audit.podezrele(hodin=1)
        self.assertEqual(v["odmitnuta_autentizace"], [])
        self.assertEqual(v["hadani_cest"], [])


class TestZaznamenani(unittest.TestCase):
    def test_zaklada_incident_s_nejvyssi_zavaznosti(self):
        zalozene = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: zalozene.append((k, d))), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.zaznamenej("cesta", co="/api/x", ip="192.0.2.9")
        self.assertEqual(len(zalozene), 1)
        klic, data = zalozene[0]
        self.assertEqual(data["db_severity"], "critical")
        self.assertEqual(data["channel_type"], "security")
        self.assertIn("192.0.2.9", klic)

    def test_klic_je_na_druh_a_adresu_ne_na_cestu(self):
        """Opakovane zkouseni z jedne adresy je jedna udalost."""
        zalozene = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: zalozene.append(k)), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.zaznamenej("cesta", co="/api/a", ip="192.0.2.9")
            api_guard.zaznamenej("cesta", co="/api/b", ip="192.0.2.9")
        self.assertEqual(zalozene[0], zalozene[1])

    def test_neznamy_druh_nepada(self):
        with mock.patch("sentinel.state.save_problem"), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.zaznamenej("vymysleny", ip="192.0.2.9")

    def test_zprava_neobsahuje_udaj(self):
        """Do notifikaci nesmi uniknout pouzity pristupovy udaj."""
        zalozene = []
        with mock.patch("sentinel.state.save_problem",
                        side_effect=lambda k, d: zalozene.append(d)), \
             mock.patch("sentinel.state.log_security_event"), \
             mock.patch("sentinel.utils.log_message"):
            api_guard.zaznamenej("udaj", ip="192.0.2.9", key_ref="abc123")
        self.assertIn("abc123", zalozene[0]["last_line"])
        self.assertNotIn("Bearer", zalozene[0]["last_line"])


if __name__ == "__main__":
    unittest.main()


class TestZapojeni(unittest.TestCase):
    """Mechanismus je k nicemu, kdyz neni v obsluze pozadavku."""

    def setUp(self):
        self.src = open(os.path.join(_ROOT, "sentinel", "chat_service.py"),
                        encoding="utf-8").read()

    def test_vyhodnocuje_se_pred_autentizaci(self):
        """Jinak by se nezaznamenal pristup bez prihlaseni."""
        self.assertIn("before_request", self.src)
        usek = self.src[self.src.index("def _api_audit_start"):]
        usek = usek[:usek.index("def _api_audit_end")]
        self.assertIn("api_guard", usek)
        self.assertIn("v_ceste", usek)

    def test_odpoved_je_nerozlisitelna(self):
        """Volajici nesmi poznat, ze se neco zaznamenalo."""
        usek = self.src[self.src.index("def _api_audit_start"):]
        usek = usek[:usek.index("def _api_audit_end")]
        self.assertIn("abort(404)", usek)

    def test_vyjimka_v_mechanismu_neshodi_pozadavek(self):
        usek = self.src[self.src.index("def _api_audit_start"):]
        usek = usek[:usek.index("def _api_audit_end")]
        self.assertIn("except Exception", usek)
        # Chyba 404 se ale propustit MUSI, jinak by ji spolkl ten except.
        self.assertIn("HTTPException", usek)

    def test_audit_neloguje_staticke_soubory(self):
        """Jinak by audit utopily obrazky a skripty."""
        usek = self.src[self.src.index("def _api_audit_end"):]
        usek = usek[:usek.index("def _add_security_headers")]
        self.assertIn("/static/", usek)
        self.assertIn("/api/", usek)

    def test_adresa_se_bere_z_hlavicky_za_proxy(self):
        """Bez toho by vsechno vypadalo jako localhost."""
        self.assertIn("X-Forwarded-For", self.src)

    def test_sledovany_udaj_je_zapojen_v_autentizaci(self):
        auth = open(os.path.join(_ROOT, "sentinel", "auth.py"),
                    encoding="utf-8").read()
        self.assertIn("je_sledovany_udaj", auth)
        usek = auth[auth.index("je_sledovany_udaj"):]
        usek = usek[:usek.index("verify_api_key")]
        # Nesmi pustit dal.
        self.assertIn("authenticate()", usek)

    def test_odkaz_na_klic_se_zapisuje_misto_klice(self):
        auth = open(os.path.join(_ROOT, "sentinel", "auth.py"),
                    encoding="utf-8").read()
        self.assertIn("odkaz_na_klic", auth)


class TestGenerovani(unittest.TestCase):
    """Co neni v konfiguraci, instalace si vygeneruje sama."""

    def setUp(self):
        api_guard._vygenerovane = None
        self.ulozeno = {}
        self.p1 = mock.patch("sentinel.state.get_setting",
                             lambda k, d=None: self.ulozeno.get(k))
        self.p2 = mock.patch("sentinel.state.set_setting",
                             lambda k, v: self.ulozeno.__setitem__(k, v))
        self.p1.start()
        self.p2.start()
        self.addCleanup(self.p1.stop)
        self.addCleanup(self.p2.stop)
        self.addCleanup(lambda: setattr(api_guard, "_vygenerovane", None))

    def _prazdna_konfigurace(self):
        return mock.patch.object(api_guard.config, "API_WATCH",
                                 {"enabled": True}, create=True)

    def test_vygeneruje_a_ulozi(self):
        with self._prazdna_konfigurace():
            c = api_guard._cfg()
        self.assertEqual(len(c["paths"]), api_guard._KOLIK_CEST)
        self.assertTrue(c["credentials"][0])
        self.assertTrue(c["records"][0])
        self.assertIn(api_guard._ULOZISTE, self.ulozeno)

    def test_hodnoty_jsou_stabilni_pres_restart(self):
        """Jinak by po restartu neplatilo nic z toho, co bylo pred nim."""
        with self._prazdna_konfigurace():
            a = api_guard._cfg()
            api_guard._vygenerovane = None
            b = api_guard._cfg()
        self.assertEqual(a["paths"], b["paths"])
        self.assertEqual(a["credentials"], b["credentials"])

    def test_dve_instalace_maji_jine_hodnoty(self):
        """Hodnoty nesmi byt dopocitatelne z kodu."""
        a = api_guard._vygeneruj()
        b = api_guard._vygeneruj()
        self.assertNotEqual(a["credentials"], b["credentials"])
        self.assertNotEqual(a["records"], b["records"])

    def test_pouziva_se_bezpecny_generator(self):
        import inspect
        src = inspect.getsource(api_guard._vygeneruj)
        self.assertIn("secrets", src)
        self.assertNotIn("random.", src)

    def test_konfigurace_ma_prednost(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": True, "paths": ["/muj/vlastni"]},
                               create=True):
            c = api_guard._cfg()
        self.assertEqual(c["paths"], ["/muj/vlastni"])
        # Co v konfiguraci neni, se doplni.
        self.assertTrue(c["credentials"])

    def test_vypnute_negeneruje(self):
        with mock.patch.object(api_guard.config, "API_WATCH",
                               {"enabled": False}, create=True):
            api_guard._cfg()
        self.assertNotIn(api_guard._ULOZISTE, self.ulozeno)

    def test_selhani_ulozeni_nepada(self):
        """Bez ulozeni by se hodnoty menily pri kazdem restartu."""
        with mock.patch("sentinel.state.set_setting",
                        side_effect=RuntimeError("db")), \
             self._prazdna_konfigurace():
            api_guard._vygenerovane = None
            c = api_guard._cfg()
        self.assertEqual(c["paths"], [])

    def test_vygenerovana_cesta_se_pozna(self):
        with self._prazdna_konfigurace():
            c = api_guard._cfg()
            nalez = api_guard.v_ceste(c["paths"][0])
        self.assertEqual(nalez[0], "cesta")

    def test_vygenerovany_udaj_se_pozna(self):
        with self._prazdna_konfigurace():
            c = api_guard._cfg()
            self.assertTrue(api_guard.je_sledovany_udaj(c["credentials"][0]))
            self.assertFalse(api_guard.je_sledovany_udaj("jiny-udaj"))

    def test_vygenerovany_zaznam_nekoliduje(self):
        """Nahodna cast brani tomu, aby past trefila skutecny uzel."""
        z = api_guard._vygeneruj()["records"][0]
        self.assertRegex(z, r"^node-[0-9a-f]{8}$")


class TestMistniPristup(unittest.TestCase):
    """Pristup ze stroje samotneho se zaznamena, ale nezaklada nalez.

    Hlaseni "odkud: 127.0.0.1" neukazuje na nikoho a vlastni provoz by
    zvonil porad. Zaznam ale zustava, aby po stourani zevnitr stroje
    byla stopa.
    """

    def test_rozpoznani_mistni_adresy(self):
        for a in ('127.0.0.1', '127.1.2.3', '::1', 'localhost', '[::1]'):
            self.assertTrue(api_guard._je_mistni(a), a)
        for a in ('10.0.0.1', '192.0.2.5', '', None, '8.8.8.8', '127a.0.0.1'):
            self.assertFalse(api_guard._je_mistni(a), repr(a))

    def test_mistni_nezaklada_nalez_ale_zaznamena_se(self):
        zalozene, udalosti = [], []
        with mock.patch.object(api_guard, 'zapnuto', return_value=True), \
             mock.patch.object(api_guard, '_cfg', return_value={}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: zalozene.append(k)), \
             mock.patch('sentinel.state.log_security_event',
                        side_effect=lambda *a, **kw: udalosti.append(a)):
            api_guard.zaznamenej('cesta', co='/x', ip='127.0.0.1')
        self.assertEqual(zalozene, [], 'z mistni adresy nesmi vzniknout nalez')
        self.assertEqual(len(udalosti), 1, 'zaznam musi zustat')

    def test_cizi_adresa_nalez_zaklada(self):
        zalozene = []
        with mock.patch.object(api_guard, 'zapnuto', return_value=True), \
             mock.patch.object(api_guard, '_cfg', return_value={}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: zalozene.append(k)), \
             mock.patch('sentinel.state.log_security_event'):
            api_guard.zaznamenej('cesta', co='/x', ip='192.0.2.66')
        self.assertEqual(len(zalozene), 1)

    def test_lze_zapnout_i_pro_mistni(self):
        zalozene = []
        with mock.patch.object(api_guard, 'zapnuto', return_value=True), \
             mock.patch.object(api_guard, '_cfg',
                               return_value={'alert_loopback': True}), \
             mock.patch('sentinel.state.save_problem',
                        side_effect=lambda k, d: zalozene.append(k)), \
             mock.patch('sentinel.state.log_security_event'):
            api_guard.zaznamenej('cesta', co='/x', ip='127.0.0.1')
        self.assertEqual(len(zalozene), 1)
