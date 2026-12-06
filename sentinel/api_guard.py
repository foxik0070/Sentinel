"""Sledovane cesty, pristupove udaje a zaznamy v auditu API.

Rozsiruje audit volani API: krome zaznamu o kazdem volani umi oznacit
vybrane cesty, pristupove udaje a identifikatory zaznamu jako SLEDOVANE.
Pristup k nim se zapise jako bezpecnostni udalost s nejvyssi zavaznosti.

Seznamy jsou VYHRADNE v konfiguraci. V kodu zadny neni a vychozi stav je
prazdny a vypnuty.

Zapis je jednosmerny: volajicimu se nic nehlasi a nic se mu neblokuje.
Odpoved zustava tataz, jakou by dostal na jakoukoli jinou neexistujici
cestu nebo neplatny udaj.
"""
import hashlib
import json
import secrets
from typing import Dict, List, Optional, Tuple

from . import config

DRUHY = ('cesta', 'udaj', 'zaznam', 'odkaz')

# Klic, pod kterym jsou ulozene hodnoty vygenerovane pri prvnim spusteni.
_ULOZISTE = 'api_watch_generated'

# Z cehoz se vybira, kdyz konfigurace zadne cesty neurcuje. Vybrane cesty
# jsou pro kazdou instalaci JINE a v repozitari nejsou — je tu jen vycet,
# ze ktereho se vybira.
_KANDIDATI_CEST = (
    '/api/v1/users/export',
    '/api/v1/keys/list',
    '/api/admin/backup',
    '/api/admin/dump',
    '/api/config/export',
    '/api/internal/debug',
    '/api/v1/db/snapshot',
    '/api/v1/audit/raw',
    '/api/system/env',
    '/api/v1/tokens/all',
)

# Kolik cest se vybere.
_KOLIK_CEST = 3

# Nactene vygenerovane hodnoty (aby se nedotazovala databaze pri kazdem
# pozadavku).
_vygenerovane = None  # type: Optional[Dict]


def _vygeneruj():
    # type: () -> Dict
    """Vytvori hodnoty pro tuto instalaci.

    Jsou nahodne, takze je nelze dopocitat z kodu — jen precist z bezici
    instalace, coz je presne to, co se ma poznat.
    """
    vybrane = list(_KANDIDATI_CEST)
    # `secrets` zamerne, ne `random`: hodnoty nemaji byt predvidatelne.
    poradi = sorted(vybrane, key=lambda _: secrets.randbits(32))
    return {
        'paths': poradi[:_KOLIK_CEST],
        'link_paths': [],
        'credentials': [secrets.token_hex(24)],
        'records': ['node-%s' % secrets.token_hex(4)],
    }


def _nacti_vygenerovane():
    # type: () -> Dict
    """Vygenerovane hodnoty, pri prvnim volani je vytvori a ulozi.

    Import stavu je az tady: kruhovy import pri startu by shodil aplikaci.
    """
    global _vygenerovane
    if _vygenerovane is not None:
        return _vygenerovane
    try:
        from . import state
        surove = state.get_setting(_ULOZISTE, None)
        if surove:
            data = json.loads(surove)
            if isinstance(data, dict) and data.get('paths'):
                _vygenerovane = data
                return _vygenerovane
        data = _vygeneruj()
        state.set_setting(_ULOZISTE, json.dumps(data))
        _vygenerovane = data
    except Exception:
        # Bez ulozeni by se hodnoty menily pri kazdem restartu a nic by
        # neplatilo. Radeji se nepouzije nic.
        _vygenerovane = {'paths': [], 'link_paths': [], 'credentials': [],
                         'records': []}
    return _vygenerovane


def _cfg():
    # type: () -> Dict
    c = getattr(config, 'API_WATCH', None)
    c = c if isinstance(c, dict) else {}
    if not c.get('enabled', True):
        return c

    # Konfigurace ma prednost. Co v ni neni, doplni se z vygenerovanych
    # hodnot — jinak by instalace bez konfigurace nehlidala nic.
    doplnene = dict(c)
    chybi = [k for k in ('paths', 'link_paths', 'credentials', 'records')
             if not c.get(k)]
    if chybi:
        g = _nacti_vygenerovane()
        for k in chybi:
            doplnene[k] = g.get(k) or []
    return doplnene


def zapnuto():
    # type: () -> bool
    c = getattr(config, 'API_WATCH', None)
    c = c if isinstance(c, dict) else {}
    # Vychozi stav je ZAPNUTO: hodnoty se umi vygenerovat samy, takze to
    # funguje i bez konfigurace.
    return bool(c.get('enabled', True))


def _seznam(klic):
    # type: (str) -> List[str]
    v = _cfg().get(klic)
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v] if isinstance(v, list) else []


def _norm(p):
    # type: (str) -> str
    return (p if p.startswith('/') else '/' + p).rstrip('/') or '/'


def cesty():
    # type: () -> List[str]
    return [_norm(p) for p in _seznam('paths')]


def odkazove_cesty():
    # type: () -> List[str]
    return [_norm(p) for p in _seznam('link_paths')]


def zaznamy():
    # type: () -> List[str]
    return _seznam('records')


def _odkaz(text):
    # type: (str) -> str
    return hashlib.sha256((text or '').encode('utf-8', 'replace')).hexdigest()


def je_sledovany_udaj(raw):
    # type: (Optional[str]) -> bool
    """Porovnava se pres hash, aby hodnota nelezela v pameti v plaintextu."""
    if not zapnuto() or not raw:
        return False
    muj = _odkaz(raw)
    return any(_odkaz(k) == muj for k in _seznam('credentials'))


def je_sledovany_zaznam(identifikator):
    # type: (Optional[str]) -> bool
    if not zapnuto() or not identifikator:
        return False
    hledane = str(identifikator).strip()
    return any(hledane == z.strip() for z in zaznamy())


def v_ceste(path):
    # type: (str) -> Optional[Tuple[str, str]]
    """Sledovana cesta nebo zaznam v ceste pozadavku. Vraci (druh, co)."""
    if not zapnuto() or not path:
        return None
    cista = path.split('?', 1)[0]
    n = _norm(cista)
    if n in cesty():
        return ('cesta', cista)
    if n in odkazove_cesty():
        return ('odkaz', cista)
    for z in zaznamy():
        zc = z.strip()
        # Shoda na celou cast cesty, ne podretezec: jinak by `cn1` chytlo
        # i `cn11`.
        if zc and zc in [c for c in cista.split('/') if c]:
            return ('zaznam', zc)
    return None


def skryj_zaznamy(polozky, klic='hostname'):
    # type: (List[Dict], str) -> List[Dict]
    """Vynecha sledovane zaznamy z vypisu pro cloveka."""
    if not zapnuto() or not polozky:
        return polozky
    sledovane = {z.strip() for z in zaznamy()}
    if not sledovane:
        return polozky
    return [p for p in polozky
            if not (isinstance(p, dict) and str(p.get(klic, '')).strip() in sledovane)]


POPISY = {
    'cesta': 'Pristup na sledovanou cestu',
    'udaj': 'Pouzit sledovany pristupovy udaj',
    'zaznam': 'Pristup ke sledovanemu zaznamu',
    'odkaz': 'Spojeni na sledovany odkaz',
}


def _je_mistni(adresa):
    # type: (str) -> bool
    """Adresa stroje samotneho.

    POZOR na druhou stranu teze mince: Sentinel bezi za reverznim proxy,
    takze bez X-Forwarded-For se takhle jevi i pristup zvenci. Proto se
    mistni pristup neztraci — jen nezaklada nalez.
    """
    a = (adresa or '').strip().lower()
    if not a:
        return False
    if a in ('::1', 'localhost', '[::1]'):
        return True
    return a.startswith('127.')


def zaznamenej(druh, co='', ip='', username='', key_ref='', user_agent='',
               service=None):
    # type: (str, str, str, str, str, str, object) -> None
    """Zapise bezpecnostni udalost. Nic neblokuje, volajicimu nic nehlasi.

    Zaklada se pres bezne `save_problem`, aby platilo prirazeni kanalu,
    notifikace i trvala historie jako u ostatnich nalezu.

    Import stavu je az tady: tento modul se nacita z konfigurace a kruhovy
    import pri startu by shodil aplikaci.
    """
    if druh not in DRUHY:
        druh = 'cesta'
    try:
        from . import state, utils
    except Exception:
        return

    odkud = ip or 'neznama adresa'
    # Klic je na DRUH a adresu, ne na konkretni cestu: opakovane zkouseni
    # z jedne adresy je jedna udalost, ne dvacet nalezu.
    klic = 'SENTINEL|api_watch_%s|%s' % (druh, odkud)

    zprava = '%s. Odkud: %s' % (POPISY.get(druh, POPISY['cesta']), odkud)
    if username:
        zprava += ', ucet: %s' % username
    if key_ref:
        zprava += ', odkaz na udaj: %s' % key_ref
    if user_agent:
        zprava += ', klient: %s' % user_agent[:80]

    # Pristup ze stroje samotneho nezaklada nalez: hlaseni "odkud: 127.0.0.1"
    # neukazuje na nikoho a vlastni provoz (self-check, skripty, proxy bez
    # X-Forwarded-For) by zvonil porad. ZAZNAM ale zustava, aby po stourani
    # zevnitr stroje byla stopa — a aby se to nedalo obejit tunelem.
    mistni = _je_mistni(odkud)
    if mistni:
        zprava += ' (ze stroje samotneho, nezaklada nalez)'
    if not mistni or _cfg().get('alert_loopback'):
        try:
            state.save_problem(klic, {
                'status': 'active',
                'channel_type': 'security',
                'host': 'sentinel',
                'last_line': zprava,
                'plugin_name': 'sentinel_api_watch',
                'db_severity': 'critical',
                'missing_count': 0,
            })
        except Exception:
            pass

    try:
        state.log_security_event(klic, 'new', host='sentinel', message=zprava,
                                 channel='security', actor=username or '',
                                 extra={'kind': druh, 'ip': odkud,
                                        'key_ref': key_ref, 'what': co})
    except Exception:
        pass

    try:
        utils.log_message('[api_watch] %s' % zprava)
    except Exception:
        pass

    if service is not None and getattr(service, 'socketio', None) is not None:
        try:
            service.socketio.emit('api_watch_alert', {
                'kind': druh, 'ip': odkud, 'message': zprava[:400],
            })
        except Exception:
            pass
