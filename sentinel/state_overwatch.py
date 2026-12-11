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
                ignorovany = 1 if u.get('ignorovany') else 0
                if ignorovany:
                    zdravy = 1

                conn.execute(
                    "INSERT INTO overwatch_nodes "
                    "(cluster, node, state, reason, unreachable, healthy,"
                    " reported_by, first_seen, last_seen, ignored) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cluster, node) DO UPDATE SET "
                    "  state       = excluded.state,"
                    "  reason      = excluded.reason,"
                    "  unreachable = excluded.unreachable,"
                    "  healthy     = excluded.healthy,"
                    "  reported_by = excluded.reported_by,"
                    "  last_seen   = excluded.last_seen,"
                    "  ignored     = excluded.ignored",
                    (cluster, jmeno, stav, duvod, nedosazitelny, zdravy,
                     reported_by, nyni, nyni, ignorovany))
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
             " reported_by, first_seen, last_seen, COALESCE(ignored, 0) FROM overwatch_nodes")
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
            'ignorovany': bool(r[9]),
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


# Rychly pas hlasi po 5 minutach; tri vynechana hlaseni = hlasic je pryc.
HLASIC_OFFLINE_S = 15 * 60


def reporters():
    # type: () -> List[Dict]
    """Instance overwatch (management uzly), odvozene z toho, kdo uzly hlasi.

    Vlastni tabulka neni potreba: kazdy uzel nese `reported_by` a `last_seen`,
    ktery se obnovuje pri kazdem hlaseni."""
    with db_lock:
        try:
            conn = _get_conn()
            radky = conn.execute(
                "SELECT reported_by, cluster, MAX(last_seen), COUNT(*), "
                "       SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END), "
                "       SUM(CASE WHEN COALESCE(ignored, 0) = 1 THEN 1 ELSE 0 END) "
                "FROM overwatch_nodes WHERE COALESCE(reported_by, '') != '' "
                "GROUP BY reported_by, cluster ORDER BY cluster, reported_by").fetchall()
            # Reporters that send through agent ingest (kind overwatch) appear even
            # without a node inventory; their heartbeat is agents.last_seen.
            agenti = {h: ls for h, ls in conn.execute(
                "SELECT hostname, last_seen FROM agents WHERE category='overwatch'").fetchall()}
        except Exception as e:
            logger.error("[overwatch] seznam hlasicu selhal: %s", e)
            return []
    nyni = datetime.now(timezone.utc)
    out = []
    radky = [list(r) for r in radky]
    for r in radky:
        if r[0] in agenti and str(agenti[r[0]] or '') > str(r[2] or ''):
            r[2] = agenti[r[0]]
    znami = {r[0] for r in radky}
    radky += [[h, '', ls, 0, 0, 0] for h, ls in sorted(agenti.items()) if h not in znami]
    # A reporter without a node inventory (scheduler checked on another node)
    # belongs to the same infrastructure as a reporter from its domain.
    def _domena(h):
        return h.split('.', 1)[1].lower() if '.' in h else ''
    klastr_domeny = {_domena(r[0]): r[1] for r in radky if r[1] and _domena(r[0])}
    for r in radky:
        if not r[1]:
            r[1] = klastr_domeny.get(_domena(r[0]), '')
    for host, cluster, naposledy, uzlu, vadnych, ignorovanych in radky:
        try:
            t = datetime.fromisoformat(naposledy)
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
            stari = (nyni - t).total_seconds()
        except (TypeError, ValueError):
            stari = None
        out.append({'host': host, 'cluster': cluster, 'naposledy': naposledy,
                    'stari_s': int(stari) if stari is not None else None,
                    'online': stari is not None and stari < HLASIC_OFFLINE_S,
                    'uzlu': int(uzlu or 0), 'vadnych': int(vadnych or 0),
                    'ignorovanych': int(ignorovanych or 0)})
    return out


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



# Oblast nalezu hlasice podle jmena pluginu (overwatch_* od scheduleru,
# agent_* z kontrol agenta). Prvni shoda vyhrava.
_OBLASTI = (
    ("ai", ("overwatch_ai", "agent_ai")),
    ("slurm", ("overwatch_slurm", "overwatch_uzly", "overwatch_node", "overwatch_scheduler", "overwatch_chyby")),
    ("ib", ("overwatch_ib", "agent_infiniband")),
    ("sssd", ("overwatch_sssd",)),
    ("root", ("agent_security_root", "root_monitor")),
    ("disks", ("agent_disk", "agent_mount", "agent_storage", "agent_filesystem", "agent_smart",
               "agent_ssd", "agent_raid", "agent_readonly", "agent_inode")),
    ("services", ("agent_systemd", "agent_service", "overwatch_jednotky")),
    ("network", ("agent_network", "agent_port", "agent_dns", "agent_ntp")),
    ("security", ("agent_security",)),
    ("hardware", ("agent_hw", "agent_temp", "agent_ecc", "agent_kernel", "agent_memory", "agent_oom")),
)


def oblast(plugin):
    p = str(plugin or "").lower()
    for nazev, prefixy in _OBLASTI:
        if any(p.startswith(x) for x in prefixy):
            return nazev
    return "other"


def detail(host, role, lang="cs"):
    """Jeden hlasic: stav, verze, pocty uzlu a aktivni nalezy po oblastech."""
    from . import host_card
    karta = host_card.data(host, role)
    hl = next((r for r in reporters() if r["host"].lower() == host.lower()), None)
    from . import nalezy_text, state
    plne = {i.get("key"): i for i in state.get_active_issues()}
    nalezy = []
    for i in karta.get("issues") or []:
        cely = plne.get(i.get("key")) or {}
        det = cely.get("details")
        if isinstance(det, str):
            try:
                det = json.loads(det or "{}")
            except ValueError:
                det = {}
        det = det if isinstance(det, dict) else {}
        if not det.get("code") and isinstance(det.get("details"), dict):
            det = det["details"]
        text = nalezy_text.text(cely.get("last_line") or i.get("text") or "", lang, det.get("code"),
                                det.get("params"), plugin=i.get("plugin"), key=i.get("key"))
        nalezy.append(dict(i, text=text, oblast=oblast(i.get("plugin"))))
    serie = []
    for sr in karta.get("series") or []:
        _, nazvy, jednotka = nalezy_text.metrika(host, sr.get("name"))
        nazev = nazvy[1] if lang == "en" else nazvy[0]
        if sr.get("name") == "agent_cycle_sec":
            nazev = "agent check cycle" if lang == "en" else "doba cyklu kontrol"
            jednotka = "s"
        serie.append(dict(sr, label=nazev + (" (%s)" % jednotka if jednotka else "")))
    return {"host": host, "reporter": hl, "agent": karta.get("agent"),
            "issues": nalezy, "series": serie}


def badge(visible_issues, sees_root):
    # type: (List[Dict], bool) -> Dict
    """Header badge: reporters online/offline and active findings of the
    overwatch hosts, with the worst severity. Uses the same visible issue list
    as the other header counts."""
    from . import user_notify
    hl = reporters()
    hosts = {r["host"].lower() for r in hl}
    rad = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    n, worst = 0, None
    for i in visible_issues:
        if str(i.get("host") or "").lower() not in hosts:
            continue
        ch = str(i.get("channel_type") or "").lower()
        if ch == "root" and not sees_root:
            continue
        n += 1
        sev = user_notify.odvod_zavaznost(ch, i.get("severity"), i.get("status"))
        if worst is None or rad.get(sev, 9) < rad.get(worst, 9):
            worst = sev
    return {"reporters": len(hl), "offline": sum(1 for r in hl if not r["online"]),
            "units": len({(r["cluster"] or r["host"]).lower() for r in hl}),
            "findings": n, "worst": worst or ""}
