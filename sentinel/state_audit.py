"""Audit volani API a vyhodnoceni, co z nich vypada jako utok.

Dosud se nelogovalo nic — ani neuspesna autentizace. Past bez zaznamu rekne
jen "neco spadlo": neni z ni poznat, kdo volal, odkud, cim a co zkousel
pred tim a potom.

ZAPISUJE SE ODKAZ NA KLIC, NIKDY KLIC SAM. Pristupovy udaj nema lezet na
vice mistech, nez je nezbytne — audit bezpecnosti nesmi byt tim, co
rozsiri plochu, kterou ma chranit.
"""
import hashlib
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import config, state_base
from .state_base import logger, _get_conn, db_lock

_sqlite = state_base.sqlite3

# Hlavicky, ze kterych se bere adresa volajiciho. Za reverzni proxy je
# skutecna adresa az v X-Forwarded-For; bez toho by vsechno vypadalo jako
# localhost (tataz past jako u Socket.IO za proxy).
HLAVICKY_ADRESY = ('X-Forwarded-For', 'X-Real-IP')


def odkaz_na_klic(klic):
    # type: (Optional[str]) -> str
    """Kratky odkaz na klic, ze ktereho klic nejde zpet.

    Pouziva se, aby se dalo spojit vice volani tehoz klice, aniz by klic
    sam kdekoli lezel.
    """
    if not klic:
        return ''
    return hashlib.sha256(klic.encode('utf-8', 'replace')).hexdigest()[:12]


def _nyni():
    return datetime.now(timezone.utc).isoformat()


def log_api_call(method, path, status, ip='', username='', key_ref='',
                 user_agent='', ms=0):
    # type: (str, str, int, str, str, str, str, int) -> None
    """Zapise jedno volani. Selhani zapisu NESMI shodit odpoved."""
    try:
        with db_lock:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO api_audit (ts, method, path, status, ip, username,"
                " key_ref, user_agent, ms) VALUES (?,?,?,?,?,?,?,?,?)",
                (_nyni(), (method or '')[:8], (path or '')[:300], int(status or 0),
                 (ip or '')[:64], (username or '')[:64], (key_ref or '')[:16],
                 (user_agent or '')[:200], int(ms or 0)))
            conn.commit()
    except Exception as e:
        # Audit je dulezity, ale ne natolik, aby jeho porucha zpusobila
        # chybu odpovedi. Zapise se do logu a jede se dal.
        logger.error("[api_audit] zapis selhal: %s", e)


def prorez():
    # type: () -> int
    """Smaze stare zaznamy. Vraci pocet smazanych."""
    dny = int(getattr(config, 'API_AUDIT_RETENTION_DAYS', 30))
    try:
        with db_lock:
            conn = _get_conn()
            c = conn.execute("DELETE FROM api_audit WHERE ts < datetime('now', ?)",
                             ('-%d days' % dny,))
            conn.commit()
            return c.rowcount or 0
    except Exception as e:
        logger.error("[api_audit] prorez selhal: %s", e)
        return 0


def podezrele(hodin=1):
    # type: (int) -> Dict
    """Co z poslednich volani vypada jako utok.

    Zamerne jen POPIS, nic to nezaklada ani neblokuje — rozhodnuti o reakci
    patri volajicimu.
    """
    hodin = max(1, min(int(hodin or 1), 24 * 30))
    okno = '-%d hours' % hodin
    out = {'hours': hodin, 'odmitnuta_autentizace': [], 'hromadne_cteni': [],
           'hadani_cest': []}
    try:
        with db_lock:
            conn = _get_conn()
            # Opakovane odmitnuta autentizace z jedne adresy.
            for r in conn.execute(
                    "SELECT ip, COUNT(*) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND status IN (401, 403) "
                    "GROUP BY ip HAVING n >= ? ORDER BY n DESC LIMIT 20",
                    (okno, int(getattr(config, 'API_AUDIT_AUTH_FAILS', 10)))):
                out['odmitnuta_autentizace'].append({'ip': r[0], 'pocet': r[1]})

            # Jedna adresa, hodne uspesnych cteni — vypada jako vycitani.
            for r in conn.execute(
                    "SELECT ip, COUNT(*) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND method = 'GET' "
                    "AND status = 200 GROUP BY ip HAVING n >= ? "
                    "ORDER BY n DESC LIMIT 20",
                    (okno, int(getattr(config, 'API_AUDIT_READ_BURST', 500)))):
                out['hromadne_cteni'].append({'ip': r[0], 'pocet': r[1]})

            # Hodne 404 z jedne adresy — hadani cest.
            for r in conn.execute(
                    "SELECT ip, COUNT(DISTINCT path) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND status = 404 "
                    "GROUP BY ip HAVING n >= ? ORDER BY n DESC LIMIT 20",
                    (okno, int(getattr(config, 'API_AUDIT_PROBE_PATHS', 20)))):
                out['hadani_cest'].append({'ip': r[0], 'ruznych_cest': r[1]})
    except Exception as e:
        logger.error("[api_audit] vyhodnoceni selhalo: %s", e)
    return out


def posledni(limit=200, ip='', jen_chyby=False):
    # type: (int, str, bool) -> List[Dict]
    """Posledni volani pro vysetrovani."""
    dotaz = ("SELECT ts, method, path, status, ip, username, key_ref, ms "
             "FROM api_audit")
    podminky, parametry = [], []
    if ip:
        podminky.append("ip = ?")
        parametry.append(ip)
    if jen_chyby:
        podminky.append("status >= 400")
    if podminky:
        dotaz += " WHERE " + " AND ".join(podminky)
    dotaz += " ORDER BY ts DESC LIMIT ?"
    parametry.append(max(1, min(int(limit or 200), 5000)))
    try:
        with db_lock:
            conn = _get_conn()
            radky = conn.execute(dotaz, parametry).fetchall()
    except Exception as e:
        logger.error("[api_audit] cteni selhalo: %s", e)
        return []
    return [{'ts': r[0], 'method': r[1], 'path': r[2], 'status': r[3],
             'ip': r[4], 'username': r[5], 'key_ref': r[6], 'ms': r[7]}
            for r in radky]
