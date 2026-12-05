"""Autonomni reakce — Sentinel sam zasahne a kazdy zasah oznami
v kategorii notifikaci "autonomy" (Autonomie).

Zapina se v config.yaml:

    autonomy:
      enabled: true            # bez toho se nic autonomne nespousti a menu
                               # "Autonomie" neni videt
      updates:
        enabled: true          # bezpecnostni hlaseni o aktualizacich ->
                               # aktualizace vsech balicku (bez restartu)
        exclude_hosts: []      # vzory hostu, ktere se neaktualizuji
        cooldown_hours: 6      # jeden host nejvys jednou za tuto dobu
        max_hosts_per_run: 10
        batch_delay_s: 120     # sber hlaseni pred spustenim davky

Aktualizace bezi pres SSH (uzivatel/klic z ssh_execution) volanim
`/usr/local/sbin/sentinel-update` (deploy/sentinel-update), na ktery ma
uzivatel sentinel na hostu sudo — nic jineho. Vysledek cele davky jde jednou
zpravou za vsechny servery.
"""
import fnmatch
import logging
import re
import threading
import time
from datetime import datetime, timezone

from . import config

logger = logging.getLogger("sentinel.autonomy")

UPDATE_CMD = "/usr/local/sbin/sentinel-update"
_SOUHRN_RE = re.compile(r"SENTINEL_UPDATE status=(\S+) upgraded=(\d+) reboot=(\S+) pm=(\S+)")

_fronta: set = set()
_fronta_lock = threading.Lock()
_davka_timer = None
_bezi = threading.Lock()


# ── config ──────────────────────────────────────────────────────────────────

def zapnuto() -> bool:
    return bool(getattr(config, "AUTONOMY_ENABLED", False))


def _upd() -> dict:
    return getattr(config, "AUTONOMY_UPDATES", {}) or {}


def aktualizace_zapnuty() -> bool:
    return zapnuto() and bool(_upd().get("enabled", False))


# ── log ─────────────────────────────────────────────────────────────────────

def _conn():
    from .state_base import _get_conn
    return _get_conn()


def zapis(kind: str, host: str, action: str, success: bool, detail: str = "", trigger: str = ""):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO autonomy_log (ts, kind, host, action, success, detail, trigger_key) "
                      "VALUES (?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(), kind, host, action,
                       1 if success else 0, (detail or "")[-4000:], trigger or ""))
            c.commit()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy log: {e}")


def historie(limit: int = 200) -> list:
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT ts, kind, host, action, success, detail, trigger_key "
                             "FROM autonomy_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        finally:
            c.close()
    except Exception:
        return []
    return [{"ts": r[0], "kind": r[1], "host": r[2], "action": r[3], "success": bool(r[4]),
             "detail": r[5], "trigger": r[6]} for r in rows]


def _posledni_uspech(host: str, kind: str) -> float:
    try:
        c = _conn()
        try:
            r = c.execute("SELECT ts FROM autonomy_log WHERE host=? AND kind=? AND success=1 "
                          "ORDER BY id DESC LIMIT 1", (host, kind)).fetchone()
        finally:
            c.close()
        return datetime.fromisoformat(r[0]).timestamp() if r else 0.0
    except Exception:
        return 0.0


# ── aktualizace ─────────────────────────────────────────────────────────────

def je_hlaseni_o_aktualizacich(key: str, plugin: str) -> bool:
    return (key or "").startswith("SEC_UPDATE|") or \
        (plugin or "").lower() == "agent_security_vulnerability_scan"


def naplanuj_aktualizaci(host: str, trigger: str = "") -> bool:
    """Zaradi host do davky. Vraci True, kdyz byl zarazen."""
    global _davka_timer
    if not aktualizace_zapnuty() or not host:
        return False
    if any(fnmatch.fnmatch(host.lower(), str(v).lower()) for v in _upd().get("exclude_hosts") or []):
        logger.info(f"autonomy: {host} je ve vyjimkach aktualizaci")
        return False
    cooldown = float(_upd().get("cooldown_hours", 6)) * 3600
    if time.time() - _posledni_uspech(host, "update") < cooldown:
        return False
    with _fronta_lock:
        _fronta.add((host, trigger))
        if _davka_timer is None:
            _davka_timer = threading.Timer(float(_upd().get("batch_delay_s", 120)), spust_davku)
            _davka_timer.daemon = True
            _davka_timer.start()
    return True


def naplanuj_z_aktivnich() -> int:
    """Po startu: aktivni hlaseni o aktualizacich (vznikla driv, nez byla
    autonomie zapnuta) se zaradi do davky. Vraci pocet hostu."""
    if not aktualizace_zapnuty():
        return 0
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT key, host, details FROM problems WHERE status='active' AND "
                             "(key LIKE 'SEC_UPDATE|%' OR key LIKE 'AGENT|%|agent_security_vulnerability_scan')"
                             ).fetchall()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy: nacteni aktivnich hlaseni: {e}")
        return 0
    n = 0
    for key, host, _ in rows:
        host = host or (key.split("|")[1] if key.count("|") >= 1 else "")
        n += 1 if naplanuj_aktualizaci(host, trigger=key) else 0
    return n


def _parsuj(out: str) -> dict:
    m = None
    for m in _SOUHRN_RE.finditer(out or ""):
        pass
    if not m:
        return {"status": "unknown", "upgraded": 0, "reboot": False, "pm": "?"}
    return {"status": m.group(1), "upgraded": int(m.group(2)),
            "reboot": m.group(3) == "yes", "pm": m.group(4)}


def aktualizuj(host: str) -> dict:
    from . import actions
    ok, out = actions.run_ssh_command_real(host, UPDATE_CMD, timeout=1800, internal=True, node=host)
    r = _parsuj(out)
    r["ok"] = bool(ok) and r["status"] == "ok"
    r["host"] = host
    r["out"] = out or ""
    return r


def spust_davku() -> list:
    """Aktualizuje zarazene hosty postupne a posle JEDNU souhrnnou zpravu."""
    global _davka_timer
    with _fronta_lock:
        polozky = sorted(_fronta)
        _fronta.clear()
        _davka_timer = None
    if not polozky or not aktualizace_zapnuty():
        return []
    vysledky = []
    odlozene = []
    with _bezi:
        hosty = {}
        for h, t in polozky:
            hosty.setdefault(h, t)
        strop = int(_upd().get("max_hosts_per_run", 10))
        cooldown = float(_upd().get("cooldown_hours", 6)) * 3600
        poradi = list(hosty.items())
        for i, (host, trig) in enumerate(poradi):
            # Interval se overuje i tesne pred spustenim: host mohl byt
            # zarazen dvakrat (dve hlaseni) nebo aktualizovan predchozi davkou.
            if time.time() - _posledni_uspech(host, "update") < cooldown:
                continue
            if len([r for r in vysledky]) >= strop:
                odlozene = poradi[i:]
                break
            try:
                r = aktualizuj(host)
            except Exception as e:
                r = {"ok": False, "host": host, "status": "exception", "upgraded": 0,
                     "reboot": False, "out": str(e)}
            zapis("update", host, UPDATE_CMD, r["ok"],
                  f"status={r['status']} upgraded={r['upgraded']} reboot={r['reboot']}\n{r['out'][-3000:]}",
                  trig)
            vysledky.append(r)
    _oznam_davku(vysledky, odlozeno=len(odlozene))
    # Odlozene hosty (nad strop davky) jdou do dalsi davky — driv se ztratily.
    for host, trig in odlozene:
        naplanuj_aktualizaci(host, trigger=trig)
    return vysledky


def _oznam_davku(vysledky: list, odlozeno: int = 0) -> None:
    if not vysledky:
        return
    ok = [r for r in vysledky if r["ok"]]
    chyba = [r for r in vysledky if not r["ok"]]
    restart = [r["host"] for r in vysledky if r.get("reboot")]
    radky = []
    for r in ok:
        radky.append(f"✓ {r['host']}: {r['upgraded']} balíčků" + (" · chce restart" if r.get("reboot") else ""))
    for r in chyba:
        posledni = (r.get("out") or "").strip().splitlines()[-1:] or [""]
        radky.append(f"✗ {r['host']}: {r.get('status')} — {posledni[0][:120]}")
    if restart:
        radky.append(f"Restart (neprovádí se automaticky): {', '.join(restart)}")
    if odlozeno:
        radky.append(f"Odloženo do další dávky: {odlozeno}")
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_update_{int(time.time())}", "autonomy",
                    ", ".join(r["host"] for r in vysledky[:5]), "\n".join(radky),
                    severity="high" if chyba else "medium",
                    title=f"🤖 [{instance}] Autonomie: aktualizace {len(ok)}/{len(vysledky)} serverů")


def oznam_zasah(host: str, action: str, success: bool, detail: str = "", trigger: str = "") -> None:
    """Jiny autonomni zasah (napr. restart sluzby) — zapis + notifikace."""
    zapis("remediation", host, action, success, detail, trigger)
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_rem_{trigger or host}_{int(time.time())}", "autonomy", host,
                    f"{'✓' if success else '✗'} {action}" + (f" — {detail[:200]}" if detail and not success else ""),
                    severity="medium" if success else "high",
                    title=f"🤖 [{instance}] Autonomie: {host}")
