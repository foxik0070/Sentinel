"""
Notifier — JEDINÁ cesta odchozích notifikací (incidenty, agenti, reporty,
eskalace).

Použití:
    from sentinel import notifier
    notifier.notify("alert_key", "security", "server01", "Disk full")
    notifier.notify("daily_report", "report", "sentinel", text, kind="report:daily")

Cíle:
  - kanál instance Teams (nastavuje admin; kategorie z config notify_channels),
  - osobní cíle uživatelů (Home Assistant, e-mail) podle jejich filtrů,
    viz user_notify.py.
MQTT se publikuje zvlášť při uložení issue (state_issues), není to notifikace
pro člověka.

Dřív byly cesty dvě (state_issues → HA, chat_service._send_notification →
Teams/HA/…) a jedna mrtvá (tento modul se nevolal), takže bezpečnostní
incident od agenta přišel do HA dvakrát a polovina kanálů v nastavení
nikdy nic neodeslala.

Throttling (363): per-severity — CRITICAL 15 min, HIGH 1h, ostatní 4h.
Retry (362): dočasné selhání → exponential backoff, max 3 pokusy, background vlákno.
"""
import json
import logging
import time
import threading
from collections import deque

import requests

from . import config, notify_log

logger = logging.getLogger("sentinel.notifier")

# ── 363: Per-severity throttle ────────────────────────────────────────────────
_THROTTLE_BY_SEV: dict[str, int] = {
    'critical': 900,    # 15 minut
    'security': 900,
    'root':     900,
    'high':     3600,   # 1 hodina
    'medium':   14400,  # 4 hodiny
    'low':      14400,
    'agent':    3600,
    'infra':    3600,
}
_THROTTLE_DEFAULT = 3600
_throttle: dict[str, float] = {}

def _throttle_seconds(channel: str) -> int:
    return _THROTTLE_BY_SEV.get(channel.lower(), _THROTTLE_DEFAULT)


# ── 362: Retry queue ──────────────────────────────────────────────────────────
_retry_queue: deque = deque(maxlen=200)  # [(fn, args, kwargs, attempt, next_run)]
_retry_lock = threading.Lock()
_RETRY_MAX = 3
_RETRY_BACKOFF = [30, 120, 300]  # sekundy mezi pokusy


def _retry_worker():
    """Background vlákno — zpracovává neúspěšné notifikace s backoffem."""
    while True:
        time.sleep(10)
        now = time.time()
        ready = []
        with _retry_lock:
            remaining = deque()
            while _retry_queue:
                item = _retry_queue.popleft()
                fn, args, kwargs, attempt, next_run = item
                if now >= next_run:
                    ready.append(item)
                else:
                    remaining.append(item)
            _retry_queue.extend(remaining)

        for fn, args, kwargs, attempt, _ in ready:
            try:
                fn(*args, **kwargs)
            except Exception as e:
                if attempt < _RETRY_MAX:
                    delay = _RETRY_BACKOFF[min(attempt, len(_RETRY_BACKOFF) - 1)]
                    with _retry_lock:
                        _retry_queue.append((fn, args, kwargs, attempt + 1, time.time() + delay))
                else:
                    logger.warning(f"Notifier: {fn.__name__} selhal po {_RETRY_MAX} pokusech: {e}")


_retry_thread = threading.Thread(target=_retry_worker, daemon=True, name="NotifierRetry")
_retry_thread.start()


def _with_retry(fn, *args, **kwargs) -> bool:
    """Spustí fn okamžitě; při výjimce zařadí do retry fronty.

    Vrací True při úspěchu (nebo když je kanál vypnutý a nic se nedělo),
    False když se odeslání nepovedlo a je naplánován retry.
    """
    try:
        fn(*args, **kwargs)
        return True
    except Exception as e:
        logger.debug(f"Notifier {fn.__name__} první pokus selhal ({e}), plánuji retry")
        with _retry_lock:
            _retry_queue.append((fn, args, kwargs, 1, time.time() + _RETRY_BACKOFF[0]))
        return False


# ── Seskupování osobních notifikací ───────────────────────────────────────────
# Série hlášení (restart, vadný detektor, výpadek sítě) znamenala desítky
# zpráv na telefon. Na každý osobní cíl: první zpráva hned, další během okna
# se sesbírají a odejdou jako jedna. Critical jdou hned, ale nejvýš
# SKUPINA_CRITICAL_HNED za okno — i chybně označená záplava se tak seskupí.
SKUPINA_OKNO_S = 120
SKUPINA_CRITICAL_HNED = 3
_skupiny: dict = {}
_skupiny_lock = threading.Lock()


def _posli_cili(cil: tuple, fn, title: str, body: str, sev: str) -> bool:
    """Odešle hned, nebo zařadí do souhrnu cíle. Vrací výsledek jako _with_retry."""
    ted = time.time()
    with _skupiny_lock:
        g = _skupiny.get(cil)
        if g is None or (ted - g["od"] >= SKUPINA_OKNO_S and not g["fronta"]):
            _skupiny[cil] = {"od": ted, "fronta": [], "timer": None, "fn": fn, "hned": 1}
            hned = True
        elif sev == "critical" and g["hned"] < SKUPINA_CRITICAL_HNED:
            g["hned"] += 1
            hned = True
        else:
            g["fronta"].append((title, body))
            g["fn"] = fn
            if g["timer"] is None:
                zbyva = max(1.0, g["od"] + SKUPINA_OKNO_S - ted)
                g["timer"] = threading.Timer(zbyva, _vyprazdni_skupinu, args=(cil,))
                g["timer"].daemon = True
                g["timer"].start()
            hned = False
    return _with_retry(fn, title, body) if hned else True


def _vyprazdni_skupinu(cil: tuple) -> None:
    with _skupiny_lock:
        g = _skupiny.get(cil)
        if not g:
            return
        polozky, g["fronta"] = g["fronta"], []
        g["timer"] = None
        # Nové okno začíná odesláním souhrnu: při trvající sérii odejde
        # nejvýš jedna zpráva za SKUPINA_OKNO_S.
        g["od"], g["hned"] = time.time(), 0
        fn = g["fn"]
    if not polozky:
        return
    if len(polozky) == 1:
        _with_retry(fn, *polozky[0])
        return
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    radky = []
    for ti, bo in polozky[:15]:
        prvni = (bo or "").strip().splitlines()[0][:160] if (bo or "").strip() else ""
        radky.append(f"• {ti}" + (f"\n  {prvni}" if prvni else ""))
    if len(polozky) > 15:
        radky.append(f"… a dalších {len(polozky) - 15}")
    _with_retry(fn, f"📦 [{instance}] {len(polozky)} hlášení za {SKUPINA_OKNO_S // 60} min",
                "\n".join(radky)[:3500])


_KAT = {"cs": {"security": "Bezpečnost", "root": "Root přístupy", "agent": "Agenti", "infra": "Infrastruktura",
               "autonomy": "Autonomie", "maintenance": "Údržba", "prediction": "Predikce"},
        "en": {"security": "Security", "root": "Root access", "agent": "Agents", "infra": "Infrastructure",
               "autonomy": "Autonomy", "maintenance": "Maintenance", "prediction": "Predictions"}}
_ZAV = {"cs": {"critical": "kritické", "high": "vysoká", "medium": "střední", "low": "nízká"},
        "en": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}}


def _lokalizace(key, channel, host, msg, sev, instance, title=None):
    """Funkce lang -> (titulek, text) pro incident."""
    from . import nalezy_text, state, user_notify
    import json as _json
    code = params = plugin = None
    try:
        p = state.get_problem(key) or {}
        plugin = p.get("plugin_name")
        det = p.get("details")
        if isinstance(det, str):
            det = _json.loads(det or "{}")
        if isinstance(det, dict) and not det.get("code") and isinstance(det.get("details"), dict):
            det = det["details"]
        if isinstance(det, dict):
            code, params = det.get("code"), det.get("params")
    except Exception:
        pass
    kat = user_notify.kategorie_kanalu(channel)
    ikona = "🚨" if sev == "critical" else ("⚠️" if sev in ("high", "medium") else "ℹ️")

    def _f(lang):
        lang = "en" if lang == "en" else "cs"
        # Titulek rika CO a KDE (detektor, stroj) — kategorie a zavaznost samy
        # o sobe nerekly, o co jde ("Infrastruktura · vysoka").
        co = nalezy_text.nazev(plugin, lang) if plugin else _KAT[lang].get(kat, channel)
        t = title or f"{ikona} [{instance}] {co}" + (f" — {host}" if host else "")
        telo = nalezy_text.text(msg, lang, code, params, plugin=plugin, key=key)
        try:
            from . import adresy
            telo = adresy.obohat(telo, lang, cekat=True)  # upozorneni muze chvili pockat na DNS
        except Exception:
            pass
        telo = telo[:600]
        return t, f"{telo}\n{_KAT[lang].get(kat, channel)} · {_ZAV[lang].get(sev, sev)}"
    return _f


def notify(key: str, channel: str, host: str, msg: str, severity: str = None,
           kind: str = "incident", cluster: str = "", status: str = None,
           title: str = None, plugin: str = "", lokalizace=None) -> int:
    """Odešle notifikaci na kanál instance a na osobní cíle uživatelů.

    kind: "incident" (filtry uživatele) nebo "report:<daily|weekly|ai_digest>"
    (odběr uživatele). Vrací počet cílů, na které se odesílalo.
    """
    from . import user_notify
    throttle_key = f"notify_{key}"
    now_ts = time.time()
    if now_ts - _throttle.get(throttle_key, 0) < _throttle_seconds(channel):
        return 0
    _throttle[throttle_key] = now_ts
    # dict rostl bez limitu (klíč per problem_key) — zahoď zámky starší než
    # nejdelší throttle okno, ty už stejně nikdy nic neumlčí
    if len(_throttle) > 500:
        _cutoff = now_ts - max(_THROTTLE_BY_SEV.values() or [14400])
        for _k in [k for k, v in _throttle.items() if v < _cutoff]:
            _throttle.pop(_k, None)

    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    sev = user_notify.odvod_zavaznost(channel, severity, status)
    if kind.startswith("report:"):
        title = title or f"📊 [{instance}] {kind[7:].replace('_', ' ')}"
        body = msg[:3500]
    elif key.startswith(("souhrn_", "autonomy_")):
        body = msg[:3500]
    else:
        title = title or None
        body = None
    # Incident: titulek i text v jazyce prijemce (kategorie, zavaznost, veta
    # z katalogu nalezy_text). Kod a parametry nalezu jsou v details issue.
    # lokalizace: volitelna funkce lang -> (titulek, text) od volajiciho (souhrny)
    _lok = lokalizace or (_lokalizace(key, channel, host, msg, sev, instance, title) if body is None else None)
    if _lok:
        title, body = _lok("cs")

    results = []
    # Kanál instance: kategorie vybírá admin v config notify_channels.
    if kind.startswith("report:") or channel.lower() in getattr(config, 'NOTIFY_CHANNELS', ()):
        results.append(_with_retry(notify_log.obal(_send_teams, "*", "teams", kind, channel, sev),
                                   title, body, channel, instance))
    try:
        cile = user_notify.prijemci(kind, channel, sev, host, cluster, plugin=plugin)
    except Exception as e:
        logger.warning(f"Notifier: výběr příjemců selhal: {e}")
        cile = []
    if not kind.startswith("report:"):
        try:
            user_notify.do_souhrnu(channel, sev, host, cluster, plugin, title, body, lok=_lok)
        except Exception as e:
            logger.warning(f"Notifier: zarazeni do denniho souhrnu selhalo: {e}")
    for _u, _typ, fn in cile:
        fn = notify_log.obal(fn, _u, _typ, kind, channel, sev)
        if kind.startswith("report:"):
            results.append(_with_retry(fn, title, body))
        else:
            t_u, b_u = title, body
            if _lok:
                try:
                    t_u, b_u = _lok(user_notify.nacti(_u).get("lang", "cs"))
                except Exception:
                    pass
            results.append(_posli_cili((_u, _typ), fn, t_u, b_u, sev))
    # Throttle se nastavuje předem (aby souběžné alerty neprošly), ale když
    # selhaly úplně všechny cíle, nesmíme alert umlčet na 15-60 min.
    if results and not any(results):
        _throttle.pop(throttle_key, None)
        logger.warning(f"Notifier: žádný cíl neuspěl pro '{key}' — throttle uvolněn, běží retry")
    return len(results)


# ── Souhrn automaticky vyřešených ─────────────────────────────────────────────
# Každé "už neprobíhá / vyřešeno" chodilo jako samostatná notifikace, takže
# noční aktualizace na deseti serverech znamenaly deset zpráv. Teď se sbírají
# po dobu okna a odejde jedna zpráva za všechny servery.
SOUHRN_OKNO_S = 600
_souhrn: list = []
_souhrn_lock = threading.Lock()
_souhrn_timer = None


def pridej_do_souhrnu(host: str, co: str, channel: str = "security") -> None:
    """Zařadí automaticky vyřešený nález do souhrnné zprávy."""
    global _souhrn_timer
    with _souhrn_lock:
        _souhrn.append((channel, host, co))
        if _souhrn_timer is None:
            _souhrn_timer = threading.Timer(SOUHRN_OKNO_S, odesli_souhrn)
            _souhrn_timer.daemon = True
            _souhrn_timer.start()


def odesli_souhrn() -> int:
    """Pošle nasbírané položky jednou zprávou. Vrací počet položek."""
    global _souhrn_timer
    with _souhrn_lock:
        polozky, _souhrn[:] = list(_souhrn), []
        _souhrn_timer = None
    if not polozky:
        return 0
    from . import nalezy_text
    hosty = sorted({h for _, h, _ in polozky})
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _lok(lang):
        en = lang == "en"
        radky = [f"• {h}: {nalezy_text.nazev(co, lang)}" for _, h, co in polozky[:40]]
        if len(polozky) > 40:
            radky.append(f"… and {len(polozky) - 40} more" if en else f"… a dalších {len(polozky) - 40}")
        t = (f"✅ [{instance}] Resolved automatically: {len(polozky)} on {len(hosty)} servers" if en
             else f"✅ [{instance}] Automaticky vyřešeno: {len(polozky)} na {len(hosty)} serverech")
        return t, "\n".join(radky)
    kanal = "security" if any(ch == "security" for ch, _, _ in polozky) else polozky[0][0]
    t_cs, b_cs = _lok("cs")
    notify(f"souhrn_vyreseno_{int(time.time())}", kanal, ", ".join(hosty[:5]),
           b_cs, severity="low", title=t_cs, lokalizace=_lok)
    return len(polozky)


# ── Denní souhrn osobních notifikací ──────────────────────────────────────────
def _souhrn_worker():
    """Jednou denne v NOTIFY_DIGEST_HOUR odesle nasbirane souhrny (user_notify)."""
    from datetime import datetime
    while True:
        time.sleep(300)
        try:
            ted = datetime.now()
            if ted.hour < int(getattr(config, 'NOTIFY_DIGEST_HOUR', 8)):
                continue
            from . import user_notify
            from .state_agents import get_setting, set_setting
            dnes = ted.strftime('%Y-%m-%d')
            if get_setting('notify_digest.sent') == dnes:
                continue
            set_setting('notify_digest.sent', dnes)
            n = user_notify.odesli_souhrny()
            if n:
                logger.info(f"Notifier: denni souhrn odeslan {n} uzivatelum")
            if ted.day == 1:
                m = user_notify.pripominka_ignorovanych()
                if m:
                    logger.info(f"Notifier: pripominka ignorovanych odeslana {m} uzivatelum")
        except Exception as e:
            logger.warning(f"Notifier: denni souhrn selhal: {e}")


threading.Thread(target=_souhrn_worker, daemon=True, name="NotifyDigest").start()


# Zpětná kompatibilita pro staré volání.
def send_notification(key: str, channel: str, host: str, msg: str) -> None:
    notify(key, channel, host, msg)


# ── Kanály instance ───────────────────────────────────────────────────────────

def _send_teams(title: str, body: str, channel: str, instance: str) -> None:
    if not getattr(config, 'TEAMS_ENABLED', False):
        return
    channels = getattr(config, 'TEAMS_CHANNELS', {})
    # Bez fallbacku na PRVNI nalezeny webhook: hlaseni pak koncila v nahodnem
    # kanalu. Vlastni webhook kanalu, pak vyslovne 'all'/'default', jinak nic.
    ch_url = (channels.get(channel) or channels.get('all') or channels.get('default'))
    if not ch_url:
        logger.debug(f"Teams: kanal '{channel}' nema webhook a neni 'all'/'default'")
        return
    try:
        requests.post(ch_url,
                      json={"poster": instance, "location": "Alert",
                            "body": {"messageBody": f"**{title}**\n{body}"}},
                      headers={"Content-Type": "application/json"}, timeout=8)
    except Exception as e:
        logger.warning(f"Teams notify failed: {e}")
        raise   # 362: propaguj do _with_retry, jinak je retry fronta mrtvá
