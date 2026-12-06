"""Inventar uzlu clusteru, ktery hlasi sentinel-overwatch z management uzlu.

Je to INVENTAR, ne seznam vad. Radek tu ma i zdravy uzel, takze je videt
stav celeho clusteru i kdyz nic nehori. Kdyby se stav posilal jen jako
issue, zdrave uzly by nikde nebyly: status `ok` projde pres `mark_resolved`
a nic po nem nezustane.

Nalezy (vady) tady nejsou — ty zaklada `routes/overwatch.py` pres
`save_problem`, aby prosly stejnou cestou jako vsechno ostatni a platilo
na ne prirazeni kanalu, ignorovani i utlumeni opakovani.
"""
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import config, state_base
from .state_base import logger, _get_conn, db_lock

# Row i vyjimky ze stejneho modulu, odkud pochazi spojeni — viz state_forensics.
_sqlite = state_base.sqlite3


def _nyni():
    return datetime.now(timezone.utc).isoformat()


def save_nodes(cluster, nodes, reported_by=''):
    # type: (str, List[Dict], str) -> int
    """Ulozi snimek uzlu jednoho clusteru. Vraci pocet zapsanych radku.

    Identita je `(cluster, node)`. Opakovane hlaseni stavajici radek jen
    aktualizuje, nezaklada novy — tim se tahle tabulka nesmi chovat jako
    kdysi `root_audit`, ktery narostl na stovky tisic radku z opakovanych
    pollu.

    Uzel, ktery v snimku chybi, se NEuzavira. U sezeni to smysl ma, protoze
    proces skonci; uzel z clusteru nezmizi tim, ze o nem jedno hlaseni
    nemluvilo. Zmizele uzly resi az retence podle `last_seen`.
    """
    if not nodes:
        return 0
    cluster = (cluster or '')[:64]
    reported_by = (reported_by or '')[:128]
    nyni = _nyni()
    zapsano = 0

    with db_lock:
        try:
            conn = _get_conn()
            for u in nodes:
                if not isinstance(u, dict):
                    continue
                jmeno = str(u.get('uzel') or u.get('node') or '').strip()[:128]
                if not jmeno:
                    continue
                stav = str(u.get('stav') or u.get('state') or '').strip()[:32]
                duvod = str(u.get('duvod') or u.get('reason') or '').strip()[:256]
                nedosazitelny = 1 if u.get('nedosazitelny') or u.get('unreachable') else 0
                zdravy = 0 if (duvod or nedosazitelny or u.get('zdravy') is False) else 1
                # Stav se posila jako jediny zdroj pravdy o zdravi az z agenta;
                # tady se jen dopocita, aby UI nemuselo znat seznam stavu.
                if u.get('zdravy') is not None:
                    zdravy = 1 if u.get('zdravy') else 0

                conn.execute(
                    "INSERT INTO overwatch_nodes "
                    "(cluster, node, state, reason, unreachable, healthy,"
                    " reported_by, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cluster, node) DO UPDATE SET "
                    "  state       = excluded.state,"
                    "  reason      = excluded.reason,"
                    "  unreachable = excluded.unreachable,"
                    "  healthy     = excluded.healthy,"
                    "  reported_by = excluded.reported_by,"
                    "  last_seen   = excluded.last_seen",
                    (cluster, jmeno, stav, duvod, nedosazitelny, zdravy,
                     reported_by, nyni, nyni))
                zapsano += 1

            # Retence: uzel, o kterem nikdo nehlasil N dni, uz v clusteru
            # neni. Vychozi je delsi okno nez u sezeni — uzel se nemeni
            # kazdou hodinu a kratka retence by mazala uzly jen proto, ze
            # overwatch chvili nebezel.
            dny = int(getattr(config, 'OVERWATCH_NODE_RETENTION_DAYS', 14))
            conn.execute("DELETE FROM overwatch_nodes WHERE last_seen < datetime('now', ?)",
                         ('-%d days' % dny,))
            conn.commit()
        except Exception as e:
            logger.error("[overwatch] ulozeni uzlu selhalo: %s", e)
            return 0
    return zapsano


def nodes(cluster='', jen_vadne=False, limit=2000):
    # type: (str, bool, int) -> List[Dict]
    """Inventar uzlu pro UI a API."""
    dotaz = ("SELECT cluster, node, state, reason, unreachable, healthy,"
             " reported_by, first_seen, last_seen FROM overwatch_nodes")
    podminky, parametry = [], []
    if cluster:
        podminky.append("cluster = ?")
        parametry.append(cluster)
    if jen_vadne:
        podminky.append("healthy = 0")
    if podminky:
        dotaz += " WHERE " + " AND ".join(podminky)
    dotaz += " ORDER BY cluster, healthy, node LIMIT ?"
    parametry.append(max(1, min(int(limit or 2000), 20000)))

    with db_lock:
        try:
            conn = _get_conn()
            radky = conn.execute(dotaz, parametry).fetchall()
        except Exception as e:
            logger.error("[overwatch] cteni uzlu selhalo: %s", e)
            return []
    return [
        {
            'cluster': r[0], 'uzel': r[1], 'stav': r[2], 'duvod': r[3],
            'nedosazitelny': bool(r[4]), 'zdravy': bool(r[5]),
            'hlasil': r[6], 'prvni_viden': r[7], 'naposledy': r[8],
        }
        for r in radky
    ]


def summary():
    # type: () -> Dict
    """Pocty na cluster. To, co se vejde do hlavicky nebo odznaku."""
    with db_lock:
        try:
            conn = _get_conn()
            radky = conn.execute(
                "SELECT cluster, COUNT(*), SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END),"
                "       MAX(last_seen) "
                "FROM overwatch_nodes GROUP BY cluster ORDER BY cluster").fetchall()
        except Exception as e:
            logger.error("[overwatch] souhrn selhal: %s", e)
            return {'clustery': [], 'uzlu': 0, 'vadnych': 0}
    clustery = [
        {'cluster': r[0], 'uzlu': int(r[1] or 0), 'vadnych': int(r[2] or 0),
         'naposledy': r[3]}
        for r in radky
    ]
    return {
        'clustery': clustery,
        'uzlu': sum(c['uzlu'] for c in clustery),
        'vadnych': sum(c['vadnych'] for c in clustery),
    }


def active_finding_keys(cluster, oblasti):
    # type: (str, List[str]) -> List[str]
    """Klice aktivnich nalezu overwatch v danych oblastech.

    Slouzi k uzavreni toho, co overwatch prestal hlasit. Overwatch posila
    POUZE vady, takze zmizeni nalezu je jediny signal, ze problem skoncil.

    Oblasti jsou potreba kvuli dvema pasum: rychly pas nesmi uzavirat nalezy
    pomaleho jen proto, ze o nich nemluvil. Hlasic proto rika, ktere oblasti
    vyhodnocoval, a uzavira se jen v nich.
    """
    if not cluster or not oblasti:
        return []
    prefix = "OVERWATCH|%s|" % cluster
    with db_lock:
        try:
            conn = _get_conn()
            radky = conn.execute(
                "SELECT key FROM problems "
                "WHERE status IN ('active', 'validating', 'acknowledged') "
                "AND key LIKE ?", (prefix + '%',)).fetchall()
        except Exception as e:
            logger.error("[overwatch] cteni aktivnich nalezu selhalo: %s", e)
            return []

    vysledek = []
    for r in radky:
        klic = r[0]
        zbytek = klic[len(prefix):]
        for o in oblasti:
            if zbytek == o or zbytek.startswith(o + ":"):
                vysledek.append(klic)
                break
    return vysledek

