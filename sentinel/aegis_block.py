"""Blocking addresses from Aegis findings: on the router (through
sentinel-alert) and/or on the bridge of Aegis sensors.

Sentinel never talks to the router itself: sentinel-alert is the single writer
(its MikroTik integration, list blocked_ips) and Sentinel calls it with a
service token that allows only block / unblock / list.

Three ways a block happens:
  * automatically, for inbound traffic from addresses on public blacklists
    (Dshield, Spamhaus DROP, CINS, ...) and for the outside address of a
    severe (severity 1) IDS alert; the latter is reported to Home Assistant
    with the actions Analyze and Unblock,
  * from a Home Assistant notification: a severe IDS alert goes to HA with
    the actions Block (outside address only) and Analyze and a one-time
    token; the actions call /api/aegis/block/offer/<token>[/analyze],
  * by hand from the Aegis window.

Only public addresses are ever blocked; config `aegis_blocking.never_block`
adds networks that must never be blocked. Settings shown in the UI live in
the database and default to on.
"""
import hashlib
import ipaddress
import json
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from . import background
from . import config
from .state_base import _get_conn, db_lock, logger

DEFAULTS = {"enabled": True, "offer_ha": True, "auto_blacklist": True, "auto_severe": True, "days": 30,
            "backend": "router"}
BACKENDS = ("router", "sensor", "both")
# Signature prefixes of reputation (blacklist) rules in ET Open.
BLACKLIST_PREFIXES = ("ET DROP ", "ET CINS ", "ET COMPROMISED ", "ET DSHIELD ", "ET 3CORESEC ")
OFFER_HOURS = 24
MAX_OFFERS_PER_HOUR = 10
MAX_AUTO_PER_HOUR = 120

_lock = threading.Lock()
_recent = {}          # ip -> time of the last block attempt / offer (in-process dedupe)
_rate = {"offer": [], "auto": []}


def _iso(dt=None):
    return (dt or datetime.now(timezone.utc)).isoformat()


def _cfg():
    return getattr(config, "AEGIS_BLOCKING", {}) or {}


def router_configured():
    return bool(_cfg().get("service_token"))


def blocking_sensors():
    """Aegis sensors that can drop on their bridge (they report a blocklist
    state with blocking enabled)."""
    from . import state_aegis
    out = []
    for s in state_aegis.sensors():
        bl = (s.get("status") or {}).get("blocklist")
        if isinstance(bl, dict) and bl.get("enabled"):
            out.append(s["host"])
    return out


def configured():
    """Something can block: the router through sentinel-alert, or a sensor."""
    return router_configured() or bool(blocking_sensors())


def targets(st=None):
    """Where blocks go now: the chosen backend, limited to what is available.
    A missing router falls back to the sensor and vice versa."""
    st = st or settings()
    want = {"router": ["router"], "sensor": ["sensor"], "both": ["router", "sensor"]}[st["backend"]]
    have = [t for t in ("router", "sensor") if (router_configured() if t == "router" else blocking_sensors())]
    out = [t for t in want if t in have]
    return out or have[:1]


def _alert_url():
    return str(_cfg().get("alert_url") or "http://127.0.0.1:5056").rstrip("/")


def _headers():
    return {"X-Service-Token": str(_cfg().get("service_token") or ""), "Content-Type": "application/json"}


def ha_key_ok(given):
    """Home Assistant actions carry a static key (aegis_blocking.ha_key) on
    top of the one-time token of the notification."""
    import hmac
    key = str(_cfg().get("ha_key") or "")
    return bool(key) and bool(given) and hmac.compare_digest(str(given), key)


def _verify():
    v = _cfg().get("verify_tls", True)
    return v if isinstance(v, (bool, str)) else True


# --- settings -----------------------------------------------------------------

def settings():
    out = dict(DEFAULTS)
    with db_lock:
        conn = _get_conn()
        try:
            for k, v in conn.execute("SELECT key, value FROM aegis_block_settings").fetchall():
                if k in DEFAULTS:
                    try:
                        out[k] = json.loads(v)
                    except ValueError:
                        pass
        except Exception:
            pass
        finally:
            conn.close()
    out["days"] = max(0, min(365, int(out.get("days") or 0)))
    if out.get("backend") not in BACKENDS:
        out["backend"] = "router"
    out["configured"] = configured()
    out["router_configured"] = router_configured()
    out["sensors"] = blocking_sensors()
    return out


def save_settings(data):
    clean = {}
    for k in ("enabled", "offer_ha", "auto_blacklist", "auto_severe"):
        if k in data:
            clean[k] = bool(data[k])
    if data.get("backend") in BACKENDS:
        clean["backend"] = data["backend"]
    if "days" in data:
        try:
            clean["days"] = max(0, min(365, int(data["days"])))
        except (TypeError, ValueError):
            pass
    with db_lock:
        conn = _get_conn()
        try:
            for k, v in clean.items():
                conn.execute("INSERT OR REPLACE INTO aegis_block_settings (key, value) VALUES (?, ?)",
                             (k, json.dumps(v)))
            conn.commit()
        finally:
            conn.close()
    return settings()


# --- what may be blocked ----------------------------------------------------------

def blockable(ip):
    """Public address not covered by never_block."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if not a.is_global:
        return False
    for net in _cfg().get("never_block") or []:
        try:
            if a in ipaddress.ip_network(str(net), strict=False):
                return False
        except ValueError:
            continue
    return True


def external_ip(alert):
    """The outside party of an alert: the public source of inbound traffic,
    otherwise the public destination of outbound traffic."""
    src, dst = alert.get("src_ip"), alert.get("dest_ip")
    if blockable(src):
        return src
    if blockable(dst):
        return dst
    return None


def is_blacklist(alert):
    return str(alert.get("signature") or "").upper().startswith(BLACKLIST_PREFIXES)


def _timeout(days):
    return "%dd" % days if days else ""


# --- router operations (through sentinel-alert) -----------------------------------

def _router_block(ip, days, source):
    try:
        r = requests.post(_alert_url() + "/api/mikrotik/block",
                          json={"ip": ip, "comment": "sentinel-aegis-%s" % source, "timeout": _timeout(days)},
                          headers=_headers(), timeout=20, verify=_verify(), allow_redirects=False)
        d = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code == 200 and bool(d.get("ok")):
            return True, ""
        return False, str(d.get("error") or "HTTP %s" % r.status_code)[:300]
    except Exception as e:
        return False, str(e)[:300]


def block(ip, days, source, reason="", sid=None, user=""):
    """Block `ip` for `days` (0 = permanent) on the chosen backend: the
    router through sentinel-alert and/or the bridge of the Aegis sensors
    (they pick the list up with their next report). Returns (ok, error)."""
    if not configured():
        return False, "blocking is not configured (no router service token and no sensor that can block)"
    if not blockable(ip):
        return False, "not a public address or excluded by never_block"
    where = targets()
    ok, err = False, ""
    if "router" in where:
        ok, err = _router_block(ip, days, source)
    if "sensor" in where:
        ok = True    # recorded here, the sensors apply it on their next report
    target = ",".join(where)
    now = datetime.now(timezone.utc)
    until = _iso(now + timedelta(days=days)) if days else ""
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO aegis_blocks (ip, created_at, until, source, reason, sid, created_by, ok, error, "
                         "target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (ip, _iso(now), until, source, str(reason)[:300], sid, str(user)[:64], int(ok), err, target))
            conn.commit()
        finally:
            conn.close()
    if ok:
        logger.info("[aegis-block] %s blocked on %s (%s, %s)", ip, target, source, _timeout(days) or "permanent")
    else:
        logger.warning("[aegis-block] blocking %s failed: %s", ip, err)
    return ok, err


def unblock(ip, user=""):
    """Remove `ip` everywhere: from the router when one is configured and
    from the sensors' list (they drop it with their next report)."""
    if not configured():
        return False, "blocking is not configured"
    ok, err = True, ""
    if router_configured():
        try:
            r = requests.post(_alert_url() + "/api/mikrotik/unblock", json={"ip": ip},
                              headers=_headers(), timeout=20, verify=_verify(), allow_redirects=False)
            ok = r.status_code == 200 and bool(r.json().get("ok"))
            err = "" if ok else "HTTP %s" % r.status_code
        except Exception as e:
            ok, err = False, str(e)[:300]
        if not ok and _on_sensor_only(ip):
            ok, err = True, ""    # the router never had it
    if ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_blocks SET removed_at=?, removed_by=? WHERE ip=? AND removed_at IS NULL",
                             (_iso(), str(user)[:64], ip))
                conn.commit()
            finally:
                conn.close()
    return ok, err


def listing():
    """Everything on the router's blocked list, with Sentinel's record where
    there is one (source, reason, who)."""
    router, connected, err = {}, False, ""
    if configured():
        try:
            r = requests.get(_alert_url() + "/api/mikrotik/blocked", headers=_headers(), timeout=15,
                             verify=_verify(), allow_redirects=False)
            if r.status_code == 200:
                d = r.json()
                router, connected = d.get("ips") or {}, bool(d.get("connected"))
            else:
                err = "HTTP %s" % r.status_code
        except Exception as e:
            err = str(e)[:200]
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, created_at, until, source, reason, sid, created_by, ok, error, "
                                "COALESCE(target, 'router') FROM aegis_blocks WHERE removed_at IS NULL "
                                "ORDER BY id").fetchall()
        finally:
            conn.close()
    applied = sensor_applied()
    ours = {}
    for ip, ca, until, src, reason, sid, by, ok, error, target in rows:
        ours[ip] = {"created_at": ca, "until": until, "source": src, "reason": reason, "sid": sid,
                    "by": by, "ok": bool(ok), "error": error, "target": target,
                    "on_sensor": ("sensor" in target and bool(ok)) and applied}
    items = []
    for ip, e in router.items():
        o = ours.pop(ip, {})
        items.append({"ip": ip, "on_router": True, "since": e.get("since"), "timeout": e.get("timeout"),
                      "comment": e.get("comment"), **o})
    for ip, o in ours.items():
        # Sentinel's record without a router entry: failed, or expired on the router.
        if o["ok"] and o["until"] and o["until"] < _iso():
            continue
        items.append({"ip": ip, "on_router": False, **o})
    items.sort(key=lambda x: str(x.get("created_at") or x.get("since") or ""), reverse=True)
    return {"items": items, "connected": connected, "error": err, "configured": configured(),
            "router_configured": router_configured(), "targets": targets(), "sensors": sensor_states()}


# --- blocking on the bridge of Aegis sensors ---------------------------------------

def _on_sensor_only(ip):
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT COALESCE(target, 'router') FROM aegis_blocks WHERE ip=? AND removed_at IS NULL "
                             "ORDER BY id DESC LIMIT 1", (ip,)).fetchone()
        finally:
            conn.close()
    return bool(r) and "router" not in r[0]


def sensor_blocklist():
    """{rev, items:[{ip, until}]} the sensors should enforce: blocks in force
    whose target includes the sensor (until = unix time, 0 = permanent).
    The revision changes with the content, so sensors only get the list
    when something changed."""
    import hashlib
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, MAX(until) FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND COALESCE(target, 'router') LIKE '%sensor%' AND (until='' OR until>?) "
                                "GROUP BY ip ORDER BY ip", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    items = []
    for ip, until in rows:
        ts = 0
        if until:
            try:
                ts = int(datetime.fromisoformat(until).timestamp())
            except ValueError:
                continue
        items.append({"ip": ip, "until": ts})
    rev = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()[:16]
    return {"rev": rev, "items": items}


def sensor_reply(reported):
    """What to put into the ingest reply for a sensor that reported its
    blocklist state: the full list when its revision differs, else nothing.
    Sensors that do not block (old version or disabled) get nothing."""
    if not isinstance(reported, dict) or not reported.get("enabled"):
        return None
    want = sensor_blocklist()
    if reported.get("rev") == want["rev"] and not reported.get("error"):
        return None
    return want


def sensor_states():
    """[{host, rev, count, error, applied}] for the UI."""
    from . import state_aegis
    want = sensor_blocklist()["rev"]
    out = []
    for s in state_aegis.sensors():
        bl = (s.get("status") or {}).get("blocklist")
        if isinstance(bl, dict) and bl.get("enabled"):
            sk = [{"ip": str(x.get("ip", ""))[:64], "reason": str(x.get("reason", ""))[:120]} for x in (bl.get("skipped") or [])[:50] if isinstance(x, dict)]
            out.append({"host": s["host"], "count": bl.get("count", 0), "error": bl.get("error") or "", "skipped": sk,
                        "applied": bl.get("rev") == want and not bl.get("error"), "last_seen": s.get("last_seen")})
    return out


def sensor_applied():
    """Every blocking sensor enforces the current list."""
    st = sensor_states()
    return bool(st) and all(x["applied"] for x in st)


def active_count():
    """Blocks by Sentinel that are in force (what HA shows)."""
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT COUNT(DISTINCT ip) FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?)", (_iso(),)).fetchone()[0]
        except Exception:
            return 0
        finally:
            conn.close()


def active_by_sid():
    """{sid: [{ip, until, source}]} of blocks that are in force, for the
    issue cards of Aegis findings."""
    out = {}
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT sid, ip, until, source FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND sid IS NOT NULL AND (until='' OR until>?) ORDER BY id", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    for sid, ip, until, source in rows:
        lst = out.setdefault(int(sid), [])
        if not any(b["ip"] == ip for b in lst):
            lst.append({"ip": ip, "until": until or "", "source": source})
    return out


def active_by_ip():
    """{ip: {until, source}} of blocks in force, whatever signature caused them: a source blocked because of a
    blacklist (another signature) is blocked for the finding of this signature too."""
    out = {}
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute("SELECT ip, until, source FROM aegis_blocks WHERE ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?) ORDER BY id", (_iso(),)).fetchall()
        except Exception:
            rows = []
        finally:
            conn.close()
    for ip, until, source in rows:
        out[ip] = {"ip": ip, "until": until or "", "source": source}
    return out


def blocks_for_finding(by_sid, by_ip, key, last_line):
    """Blocks to show on the card of an Aegis finding: those of its signature plus those of any address named in its
    text (the same list, no address twice)."""
    import re
    out = []
    try:
        out = list(by_sid.get(int(str(key).rsplit('|sid:', 1)[1]), []))
    except (ValueError, IndexError):
        pass
    seen = {b["ip"] for b in out}
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", str(last_line or "")):
        if ip in by_ip and ip not in seen:
            seen.add(ip)
            out.append(by_ip[ip])
    return out


# --- offers through Home Assistant -------------------------------------------------

def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _rate_ok(kind, limit):
    now = time.time()
    with _lock:
        _rate[kind] = [t for t in _rate[kind] if now - t < 3600]
        if len(_rate[kind]) >= limit:
            return False
        _rate[kind].append(now)
        return True


def _seen_recently(ip, hours):
    now = time.time()
    with _lock:
        if now - _recent.get(ip, 0) < hours * 3600:
            return True
        _recent[ip] = now
    return False


def _blocked(ip):
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM aegis_blocks WHERE ip=? AND ok=1 AND removed_at IS NULL "
                                "AND (until='' OR until>?) LIMIT 1", (ip, _iso())).fetchone() is not None
        finally:
            conn.close()


def _offered(ip, sid):
    """An offer for the same outside address (or, without one, the same
    signature) in the last OFFER_HOURS."""
    since = _iso(datetime.now(timezone.utc) - timedelta(hours=OFFER_HOURS))
    with db_lock:
        conn = _get_conn()
        try:
            if ip:
                q = conn.execute("SELECT 1 FROM aegis_block_offers WHERE ip=? AND created_at>? LIMIT 1", (ip, since))
            else:
                q = conn.execute("SELECT 1 FROM aegis_block_offers WHERE ip='' AND sid=? AND created_at>? LIMIT 1",
                                 (sid, since))
            return q.fetchone() is not None
        finally:
            conn.close()


def _blocked_or_offered(ip):
    return _blocked(ip) or _offered(ip, None)


CRITICAL_CATEGORIES = (
    "a network trojan was detected",
    "malware command and control activity detected",
    "domain observed used for c2 detected",
    "successful administrator privilege gain",
    "executable code was detected",
)


def alert_severity(alert):
    return "critical" if str(alert.get("category") or "").lower() in CRITICAL_CATEGORIES else "high"


def _recipients(host, severity):
    """Admins with Home Assistant whose notification filters want this
    Aegis finding: [(user, settings, webhook_id)]."""
    from . import user_notify, utils
    channel = utils.channel_for_plugin("aegis_ids")
    out = []
    for u, role, s, enc in user_notify._all_users():
        role = user_notify._current_role(u, role)
        if role not in ("admin", "superadmin"):
            continue
        from . import permissions
        if permissions.resolve(u, role).scope is not None:
            continue                         # the probe is not a machine of a user with a machine scope
        webhook = user_notify._decrypt(enc) if enc else ""
        if not (s.get("ha_on") and s.get("ha_url") and webhook):
            continue
        if not user_notify.wants_incident(s, role, channel, severity, host, "", plugin="aegis_ids"):
            continue
        out.append((u, s, webhook))
    return out


def ha_takes_over(role):
    """The actionable Aegis notification replaces the plain one in HA."""
    try:
        return role in ("admin", "superadmin") and settings()["offer_ha"]
    except Exception:
        return False


def _dur(days, en):
    return ("%d days" % days if en else "%d dní" % days) if days else ("permanently" if en else "trvale")


def _actions(token, can_block, days, en, can_unblock=False):
    acts = []
    if can_block:
        acts.append({"action": "SENTINEL_BLOCK_" + token,
                     "title": ("Block (%s)" if en else "Zablokovat (%s)") % _dur(days, en)})
    acts.append({"action": "SENTINEL_ANALYZE_" + token, "title": "Analyze" if en else "Analyzovat"})
    if can_unblock:
        acts.append({"action": "SENTINEL_UNBLOCK_" + token, "title": "Unblock" if en else "Odblokovat"})
    return acts


def _can_block(ip, st):
    return bool(ip) and st["enabled"] and configured() and blockable(ip) and not _blocked(ip)


def offer(alert, host="", blocked=None):
    """Send a severe Aegis alert to Home Assistant. Actions: Block (outside
    address not blocked yet) or, after an automatic block (`blocked` =
    (ok, error)), Unblock; Analyze always. One-time token per notification.
    Returns the number of recipients."""
    st = settings()
    if not st["offer_ha"]:
        return 0
    ip = external_ip(alert) or ""
    sid = alert.get("sid")
    if blocked is None and (_offered(ip, sid) or not _rate_ok("offer", MAX_OFFERS_PER_HOUR)):
        return 0
    sev = alert_severity(alert)
    rcpt = _recipients(host, sev)
    if not rcpt:
        return 0
    auto_ok = bool(blocked and blocked[0])
    can_block = False if blocked is not None else _can_block(ip, st)
    token = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    sig = str(alert.get("signature") or "")[:160]
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO aegis_block_offers (token_hash, ip, reason, sid, created_at, expires_at, "
                         "alert_id, host, used_at, result) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (_hash(token), ip, sig, sid, _iso(now), _iso(now + timedelta(hours=OFFER_HOURS)),
                          alert.get("id"), str(host)[:128], _iso(now) if blocked is not None else None,
                          ("ok" if auto_ok else str(blocked[1])[:200]) if blocked is not None else ""))
            conn.commit()
        finally:
            conn.close()
    from . import user_notify
    days = st["days"]
    flow = "%s → %s%s" % (alert.get("src_ip"), alert.get("dest_ip"),
                          ":%s" % alert["dest_port"] if alert.get("dest_port") else "")
    n = 0
    for u, s, webhook in rcpt:
        en = s.get("lang") == "en"
        title = "Aegis%s%s: %s" % ((" – blocked" if en else " – zablokováno") if auto_ok else "",
                                   (" (critical)" if en else " (kritické)") if sev == "critical" else "", sig)
        lines = [flow, (("Sensor: %s" if en else "Sonda: %s") % host)]
        if blocked is not None:
            if auto_ok:
                lines.append(("Automatically blocked %s (%s)." if en else
                              "%s automaticky zablokována (%s).") % (ip, _dur(days, en)))
            else:
                lines.append(("Automatic block of %s failed: %s" if en else
                              "Automatická blokace %s selhala: %s") % (ip, blocked[1]))
        elif can_block:
            lines.append(("Block %s (%s)?" if en else "Zablokovat %s (%s)?")
                         % (ip, _dur(days, en)))
        elif ip and _blocked(ip):
            lines.append(("%s is already blocked." if en else "%s je už zablokovaná.") % ip)
        try:
            user_notify.send_ha(s["ha_url"], webhook, title, "\n".join(lines), extra={
                "sentinel_action": "aegis", "ip": ip, "token": token,
                "actions": _actions(token, can_block, days, en, can_unblock=auto_ok)})
            n += 1
        except Exception as e:
            logger.warning("[aegis-block] notification for sid %s not sent to %s: %s", sid, u, e)
    return n


def _offer_row(token):
    if not token or len(token) > 100:
        return None, "invalid token"
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT token_hash, ip, reason, sid, expires_at, used_at, alert_id, host, analyzed_at, result "
                             "FROM aegis_block_offers WHERE token_hash=?", (_hash(token),)).fetchone()
        finally:
            conn.close()
    if not r:
        return None, "unknown token"
    row = dict(zip(("hash", "ip", "reason", "sid", "expires", "used", "alert_id", "host", "analyzed", "result"), r))
    if row["expires"] < _iso():
        return None, "expired"
    return row, ""


def use_offer(token):
    """Execute a block from an offer. One use only, within OFFER_HOURS."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    if not row["ip"]:
        return False, "nothing to block"
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET used_at=? WHERE token_hash=? AND used_at IS NULL",
                               (_iso(), row["hash"]))
            conn.commit()
            if cur.rowcount != 1:
                return False, "already used"
        finally:
            conn.close()
    ok, err = block(row["ip"], settings()["days"], "ha", row["reason"], row["sid"], "home-assistant")
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("UPDATE aegis_block_offers SET result=? WHERE token_hash=?", ("ok" if ok else err, row["hash"]))
            conn.commit()
        finally:
            conn.close()
    return ok, (row["ip"] if ok else err)


def unblock_offer(token):
    """Undo an automatic block from its Home Assistant notification. Once."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET result='unblocked' WHERE token_hash=? AND result='ok'",
                               (row["hash"],))
            conn.commit()
            if cur.rowcount != 1:
                return False, "nothing to unblock"
        finally:
            conn.close()
    ok, err = unblock(row["ip"], "home-assistant")
    if not ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_block_offers SET result='ok' WHERE token_hash=?", (row["hash"],))
                conn.commit()
            finally:
                conn.close()
    return ok, (row["ip"] if ok else err)


# AI call (set by the routes: service.execute_ollama) and the prompt shared
# with the explain button in the UI.
_ai = {"call": None}


def set_ai(fn):
    _ai["call"] = fn


def explain_prompt(alert, lang):
    from . import ai_guard
    fields = {k: alert.get(k) for k in ("signature", "category", "severity", "src_ip", "src_port", "dest_ip",
                                        "dest_port", "proto", "app_proto", "sid", "rev", "sid_count")}
    fields.update(alert.get("data") or {})
    raw = "\n".join("%s: %s" % (k, v) for k, v in fields.items() if v not in (None, "", {}))
    return ("You are a network security analyst. A Suricata IDS sensor on a home network bridge "
            "raised the alert below. Explain briefly: (1) what the rule detects, (2) how likely it is a "
            "false positive on a home network and why, (3) what to check or do next. Max 8 sentences. "
            "Answer in %s.\n\n%s" % ("English" if lang == "en" else "Czech",
                                      ai_guard.untrusted(raw, "IDS alert", max_len=4000)))


def analyze_offer(token):
    """Start the AI analysis of the alert behind a notification; the result
    goes back to Home Assistant. Once per notification."""
    row, err = _offer_row(token)
    if not row:
        return False, err
    if not row["alert_id"] or not _ai["call"]:
        return False, "analysis not available"
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_block_offers SET analyzed_at=? WHERE token_hash=? AND analyzed_at IS NULL",
                               (_iso(), row["hash"]))
            conn.commit()
            if cur.rowcount != 1:
                return False, "already analyzed"
        finally:
            conn.close()
    if not background.submit("aegis", _analyze, row, token):
        with db_lock:  # refused: give the notification its single analysis back
            conn = _get_conn()
            try:
                conn.execute("UPDATE aegis_block_offers SET analyzed_at=NULL WHERE token_hash=?", (row["hash"],))
                conn.commit()
            finally:
                conn.close()
        return False, "busy"
    return True, ""


def _analyze(row, token):
    from . import state_aegis, user_notify
    try:
        alert = state_aegis.alert(row["alert_id"])
        if not alert:
            return
        st = settings()
        ip = row["ip"]
        can_block = _can_block(ip, st) and not row["used"]
        can_unblock = row.get("result") == "ok" and bool(ip) and _blocked(ip)
        rcpt = _recipients(row["host"], alert_severity(alert))
        replies = {}
        for u, s, webhook in rcpt:
            lang = "en" if s.get("lang") == "en" else "cs"
            if lang not in replies:
                try:
                    replies[lang] = (_ai["call"](explain_prompt(alert, lang), num_ctx=4096, max_tokens=500,
                                                 lang=lang) or "").strip()
                except Exception as e:
                    replies[lang] = ""
                    logger.warning("[aegis-block] analysis failed: %s", e)
            en = lang == "en"
            text = replies[lang] or ("The analysis failed." if en else "Analýza se nepovedla.")
            title = ("Aegis analysis: %s" if en else "Aegis analýza: %s") % str(alert.get("signature") or "")[:120]
            try:
                user_notify.send_ha(s["ha_url"], webhook, title, text[:1800], extra={
                    "sentinel_action": "aegis", "ip": ip, "token": token,
                    "actions": [a for a in _actions(token, can_block, st["days"], en, can_unblock)
                                if not a["action"].startswith("SENTINEL_ANALYZE_")]})
            except Exception as e:
                logger.warning("[aegis-block] analysis not sent to %s: %s", u, e)
    except Exception as e:
        logger.warning("[aegis-block] analysis: %s", e)


# --- from the ingest ----------------------------------------------------------------

def process_alerts(host, alerts):
    """Auto-block blacklisted inbound sources, offer severe alerts. Runs in a
    background thread: router calls must not hold up the sensor's report."""
    st = settings()
    for a in alerts:
        try:
            src = a.get("src_ip")
            if is_blacklist(a):
                if (st["enabled"] and configured() and st["auto_blacklist"] and blockable(src) and not blockable(a.get("dest_ip"))
                        and not _seen_recently(src, 6) and not _blocked_or_offered(src)
                        and _rate_ok("auto", MAX_AUTO_PER_HOUR)):
                    block(src, st["days"], "blacklist", str(a.get("signature") or "")[:200], a.get("sid"),
                          "auto")
            elif a.get("severity") == 1:
                ip = external_ip(a)
                # Automatically only an attacker (outside source) or an outside
                # destination in a critical category (C2, trojan). Other outbound
                # severe alerts (e.g. remote-access tools) are only offered.
                auto_ok = ip and (ip == a.get("src_ip") or alert_severity(a) == "critical")
                if (auto_ok and st["enabled"] and st["auto_severe"] and configured() and not _blocked(ip)
                        and not _seen_recently(ip, 6) and _rate_ok("auto", MAX_AUTO_PER_HOUR)):
                    res = block(ip, st["days"], "severe", str(a.get("signature") or "")[:200], a.get("sid"), "auto")
                    offer(a, host, blocked=res)
                    continue
                key = ip or "sid:%s" % a.get("sid")
                if not _seen_recently("offer:" + key, 1):
                    offer(a, host)
        except Exception as e:
            logger.warning("[aegis-block] %s", e)


def process_async(host, alerts):
    if alerts:
        background.submit("aegis", process_alerts, host, list(alerts))
