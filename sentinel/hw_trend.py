"""Trend opotrebeni hardwaru z metrik agenta (483).

Agent posila kazdych ~10 min metriky (disk_used_pct:, smart_*:, edac_ce:,
temp_cpu). Telemetrie se drzi jen dny, opotrebeni se ale projevuje za tydny —
proto se z kazde metriky drzi DENNI SOUHRN (min/max/prumer/posledni) v tabulce
hw_daily po HW_DAILY_RETENTION_DAYS (180).

Z trendu se hlasi (deterministicky, bez AI):
  - disk se podle linearniho trendu za 14 dni zaplni do HW_DISK_FULL_DAYS (14),
  - za 7 dni pribyly realokovane/cekajici sektory, chyby media nebo ECC chyby,
  - opotrebeni SSD dosahne 100 % do HW_WEAR_DAYS (180).
Kdyz stav pomine, issue se uzavre. Teplota se jen uklada (grafy).
"""
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

PREFIXY = ("disk_used_pct:", "smart_realloc:", "smart_pending:", "smart_media_errors:",
           "smart_wear_used_pct:", "edac_ce:", "temp_cpu")
_POCITADLA = {"smart_realloc:": "reallocated sectors", "smart_pending:": "pending sectors",
              "smart_media_errors:": "media integrity errors", "edac_ce:": "correctable memory (ECC) errors"}
_posledni_vyhodnoceni = {}
_zamek = threading.Lock()


def je_trendova(metric: str) -> bool:
    return any(metric.startswith(p) for p in PREFIXY)


def zaznamenej(conn, host: str, metriky: dict, den: str = None):
    """Upsert denniho souhrnu (volano pri ingestu, spojeni drzi volajici)."""
    den = den or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for metric, hodnota in metriky.items():
        if not je_trendova(str(metric)):
            continue
        try:
            v = float(hodnota)
        except (TypeError, ValueError):
            continue
        conn.execute(
            "INSERT INTO hw_daily (host, metric, day, vmin, vmax, vsum, n, vlast) VALUES (?,?,?,?,?,?,1,?) "
            "ON CONFLICT(host, metric, day) DO UPDATE SET vmin=min(vmin, excluded.vmin), "
            "vmax=max(vmax, excluded.vmax), vsum=vsum+excluded.vsum, n=n+1, vlast=excluded.vlast",
            (host, metric, den, v, v, v, v))


def _sklon(body):
    """Linearni regrese: (sklon za den, posledni hodnota) z [(den_index, hodnota)]."""
    n = len(body)
    sx = sum(x for x, _ in body); sy = sum(y for _, y in body)
    sxx = sum(x * x for x, _ in body); sxy = sum(x * y for x, y in body)
    jm = n * sxx - sx * sx
    if not jm:
        return 0.0
    return (n * sxy - sx * sy) / jm


def nalezy(radky, ted=None, disk_dni=14, wear_dni=180):
    """radky: [(metric, day 'YYYY-MM-DD', vmax, vlast)] jednoho hostu -> {metric: zprava}."""
    ted = ted or datetime.now(timezone.utc)
    dnes = ted.date()
    po_metrice = {}
    for metric, den, vmax, vlast in radky:
        d = datetime.strptime(den, "%Y-%m-%d").date()
        po_metrice.setdefault(metric, []).append(((d - dnes).days, vmax, vlast))
    out = {}
    for metric, body in po_metrice.items():
        body.sort()
        if metric.startswith("disk_used_pct:"):
            okno = [(x, v) for x, v, _ in body if x >= -14]
            if len(okno) < 5:
                continue
            k = _sklon(okno)
            posledni = body[-1][2]
            if k > 0.05 and posledni < 100:
                zbyva = (100.0 - posledni) / k
                if zbyva <= disk_dni:
                    out[metric] = ("Disk %s will be full in about %d days at the current rate (%.0f%% used, +%.1f%% per day)."
                                   % (metric.split(":", 1)[1], max(1, round(zbyva)), posledni, k))
        elif metric.startswith("smart_wear_used_pct:"):
            okno = [(x, v) for x, v, _ in body if x >= -30]
            if len(okno) < 7:
                continue
            k = _sklon(okno)
            posledni = body[-1][2]
            if k > 0 and (100.0 - posledni) / k <= wear_dni:
                out[metric] = ("SSD %s wear is %.0f%% and growing %.2f%% per day — end of rated life in about %d days."
                               % (metric.split(":", 1)[1], posledni, k, max(1, round((100.0 - posledni) / k))))
        else:
            for prefix, popis in _POCITADLA.items():
                if metric.startswith(prefix):
                    stare = [v for x, v, _ in body if x <= -7]
                    zaklad = stare[-1] if stare else (body[0][1] if body[0][0] <= -1 else None)
                    if zaklad is None:
                        break
                    posledni = body[-1][2]
                    if posledni > zaklad:
                        out[metric] = ("%s on %s grew from %d to %d in the last 7 days — early sign of hardware failure."
                                       % (popis.capitalize(), metric.split(":", 1)[1], zaklad, posledni))
                    break
    return out


def vyhodnot(host: str, force: bool = False):
    """Nejvys jednou za hodinu na host: zalozi/uzavre issues HW_TREND|host|metric."""
    from . import config, state
    from .state_base import _get_conn
    ted = time.time()
    with _zamek:
        if not force and ted - _posledni_vyhodnoceni.get(host, 0) < 3600:
            return
        _posledni_vyhodnoceni[host] = ted
    od = (datetime.now(timezone.utc) - timedelta(days=31)).strftime("%Y-%m-%d")
    c = _get_conn()
    try:
        radky = c.execute("SELECT metric, day, vmax, vlast FROM hw_daily WHERE host=? AND day >= ?", (host, od)).fetchall()
    finally:
        c.close()
    # Tytez predpovedi jako okno Predikce & Trendy — kdyby notifikace a okno
    # pocitaly kazde jinak, rozesla by se cisla (viz odznak vs. modal, bod 40).
    from . import predikce
    po_metrice = {}
    for metric, den, vmax, _vlast in radky:
        if vmax is not None:
            po_metrice.setdefault(metric, []).append((den, float(vmax)))
    dnes = datetime.now(timezone.utc).date()
    limit = {"full": getattr(config, 'HW_DISK_FULL_DAYS', 14), "wear": getattr(config, 'HW_WEAR_DAYS', 180),
             "growing": 0}
    zjisteno = {}
    for metric, rada in po_metrice.items():
        rada.sort()
        p = predikce._predpoved(host, metric, rada, dnes, "cs")
        if p and p["days"] <= limit.get(p["kind"], 0):
            p_en = predikce._predpoved(host, metric, rada, dnes, "en")
            zjisteno[metric] = (p, p_en["text"] if p_en else p["text"])
    prefix = "HW_TREND|%s|" % host
    for metric, (p, text_en) in zjisteno.items():
        klic = prefix + metric
        # Novy nalez posle notifikaci sam save_problem (kategorie Predikce).
        state.save_problem(klic, {
            "status": "active", "channel_type": "PREDICTION", "host": host, "plugin_name": "hw_trend",
            "severity": p["severity"], "last_line": p["text"],
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "details": {"code": "prediction", "params": {"text_cs": p["text"], "text_en": text_en,
                                                         "days": p["days"], "kind": p["kind"]}}})
        state.set_issue_severity(klic, p["severity"])
    for i in state.get_active_issues():
        k = str(i.get("key") or "")
        if k.startswith(prefix) and k[len(prefix):] not in zjisteno:
            state.resolve_problem(k, reason="auto_recovered")


def prune(days: int = 180) -> int:
    from .state_base import _get_conn, db_lock
    hranice = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    with db_lock:
        c = _get_conn()
        try:
            n = c.execute("DELETE FROM hw_daily WHERE day < ?", (hranice,)).rowcount
            c.commit()
            return n
        finally:
            c.close()
