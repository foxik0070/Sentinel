"""Denni souhrny metrik senzoru (vse mimo agenty) pro predikce a trendy.

Surova telemetrie se drzi jen par dni; na trend za tydny je potreba denni
souhrn. Metriky agentu (kategorie = jmeno stroje) uz maji hw_daily, sem jdou
ostatni kategorie. Drzi se 365 dni (~500 metrik x 365 = stovky tisic radku).
"""
import time

_VYNECHAT = {"sentinel", "general"}
_agenti = {"ts": 0.0, "jmena": set()}
UCHOVAT_DNI = 365


def _jmena_agentu(conn):
    if time.time() - _agenti["ts"] > 300:
        try:
            _agenti["jmena"] = {r[0] for r in conn.execute("SELECT hostname FROM agents")}
        except Exception:
            pass
        _agenti["ts"] = time.time()
    return _agenti["jmena"]


def zaznamenej(conn, radky):
    """radky: [(ts_iso, category, metric, value)] — upsert denniho souhrnu (spojeni drzi volajici)."""
    agenti = _jmena_agentu(conn)
    for ts, cat, metric, v in radky:
        if not cat or cat in _VYNECHAT or cat in agenti:
            continue
        try:
            v = float(v)
        except (TypeError, ValueError):
            continue
        if abs(v) > 1e6:      # chybne cteni cidla (napr. 2^32/100)
            continue
        conn.execute(
            "INSERT INTO metric_daily (category, metric, day, vmin, vmax, vsum, n, vlast) VALUES (?,?,?,?,?,?,1,?) "
            "ON CONFLICT(category, metric, day) DO UPDATE SET vmin=min(vmin, excluded.vmin), "
            "vmax=max(vmax, excluded.vmax), vsum=vsum+excluded.vsum, n=n+1, vlast=excluded.vlast",
            (cat, metric, str(ts)[:10], v, v, v, v))


def prune(conn):
    conn.execute("DELETE FROM metric_daily WHERE day < date('now', ?)", ("-%d days" % UCHOVAT_DNI,))
