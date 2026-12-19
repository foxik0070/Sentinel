"""
Notifier — the ONLY path for outgoing notifications (incidents, agents, reports,
escalations).

Usage:
    from sentinel import notifier
    notifier.notify("alert_key", "security", "server01", "Disk full")
    notifier.notify("daily_report", "report", "sentinel", text, kind="report:daily")

Targets:
  - the instance Teams channel (set by the admin; categories from config notify_channels),
  - users' personal targets (Home Assistant, e-mail) according to their filters,
    see user_notify.py.
MQTT is published separately when an issue is saved (state_issues); it is not a notification
for a human.

There used to be two paths (state_issues → HA, chat_service._send_notification →
Teams/HA/…) and one dead one (this module was never called), so a security
incident from an agent arrived in HA twice and half of the channels in the settings
never sent anything.

Throttling (363): per severity — CRITICAL 15 min, HIGH 1h, others 4h.
Retry (362): temporary failure → exponential backoff, max 3 attempts, background thread.
"""
import logging
import time
import threading
from collections import deque

import requests

from . import config, notify_log

logger = logging.getLogger("sentinel.notifier")

# ── 363: Per-severity throttle ────────────────────────────────────────────────
_THROTTLE_BY_SEV: dict[str, int] = {
    'critical': 900,    # 15 minutes
    'security': 900,
    'root':     900,
    'high':     3600,   # 1 hour
    'medium':   14400,  # 4 hours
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
_RETRY_BACKOFF = [30, 120, 300]  # seconds between attempts


def _retry_worker():
    """Background thread — processes failed notifications with backoff."""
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
                    logger.warning(f"Notifier: {fn.__name__} failed after {_RETRY_MAX} attempts: {e}")


_retry_thread = threading.Thread(target=_retry_worker, daemon=True, name="NotifierRetry")
_retry_thread.start()


def _with_retry(fn, *args, **kwargs) -> bool:
    """Runs fn immediately; on exception puts it into the retry queue.

    Returns True on success (or when the channel is disabled and nothing happened),
    False when sending failed and a retry is scheduled.
    """
    try:
        fn(*args, **kwargs)
        return True
    except Exception as e:
        logger.debug(f"Notifier {fn.__name__} first attempt failed ({e}), scheduling retry")
        with _retry_lock:
            _retry_queue.append((fn, args, kwargs, 1, time.time() + _RETRY_BACKOFF[0]))
        return False


# ── Grouping of personal notifications ────────────────────────────────────────
# A series of reports (restart, faulty detector, network outage) meant dozens
# of messages to the phone. Per personal target: the first message goes immediately,
# further ones within the window are collected and sent as one. Critical ones go
# immediately, but at most SKUPINA_CRITICAL_HNED per window — so even a mislabelled flood gets grouped.
GROUP_WINDOW_S = 120
GROUP_CRITICAL_IMMEDIATE = 3
_groups: dict = {}
_groups_lock = threading.Lock()


def _send_to_target(target: tuple, fn, title: str, body: str, sev: str) -> bool:
    """Sends immediately, or queues into the target's summary. Returns the result like _with_retry."""
    now = time.time()
    with _groups_lock:
        g = _groups.get(target)
        if g is None or (now - g["od"] >= GROUP_WINDOW_S and not g["fronta"]):
            _groups[target] = {"od": now, "fronta": [], "timer": None, "fn": fn, "hned": 1}
            immediate = True
        elif sev == "critical" and g["hned"] < GROUP_CRITICAL_IMMEDIATE:
            g["hned"] += 1
            immediate = True
        else:
            g["fronta"].append((title, body))
            g["fn"] = fn
            if g["timer"] is None:
                remaining = max(1.0, g["od"] + GROUP_WINDOW_S - now)
                g["timer"] = threading.Timer(remaining, _flush_group, args=(target,))
                g["timer"].daemon = True
                g["timer"].start()
            immediate = False
    return _with_retry(fn, title, body) if immediate else True


def _flush_group(target: tuple) -> None:
    with _groups_lock:
        g = _groups.get(target)
        if not g:
            return
        items, g["fronta"] = g["fronta"], []
        g["timer"] = None
        # A new window starts with sending the summary: during an ongoing series
        # at most one message per SKUPINA_OKNO_S goes out.
        g["od"], g["hned"] = time.time(), 0
        fn = g["fn"]
    if not items:
        return
    if len(items) == 1:
        _with_retry(fn, *items[0])
        return
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    lines = []
    for ti, bo in items[:15]:
        first = (bo or "").strip().splitlines()[0][:160] if (bo or "").strip() else ""
        lines.append(f"• {ti}" + (f"\n  {first}" if first else ""))
    if len(items) > 15:
        lines.append(f"… a dalších {len(items) - 15}")
    _with_retry(fn, f"📦 [{instance}] {len(items)} hlášení za {GROUP_WINDOW_S // 60} min",
                "\n".join(lines)[:3500])


_CATEGORY_LABELS = {"cs": {"security": "Bezpečnost", "root": "Root přístupy", "agent": "Agenti", "infra": "Infrastruktura",
               "autonomy": "Autonomie", "maintenance": "Údržba", "prediction": "Predikce", "seccenter": "Security Center"},
        "en": {"security": "Security", "root": "Root access", "agent": "Agents", "infra": "Infrastructure",
               "autonomy": "Autonomy", "maintenance": "Maintenance", "prediction": "Predictions", "seccenter": "Security Center"}}
_SEVERITY_LABELS = {"cs": {"critical": "kritické", "high": "vysoká", "medium": "střední", "low": "nízká"},
        "en": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}}


def _localize(key, channel, host, msg, sev, instance, title=None):
    """Function lang -> (title, text) for an incident."""
    from . import finding_text, state, user_notify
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
    category = user_notify.channel_category(channel)
    icon = "🚨" if sev == "critical" else ("⚠️" if sev in ("high", "medium") else "ℹ️")

    def _f(lang):
        lang = "en" if lang == "en" else "cs"
        # The title says WHAT and WHERE (detector, machine) — category and severity
        # on their own did not say what it is about ("Infrastructure · high").
        what = finding_text.detector_name(plugin, lang) if plugin else _CATEGORY_LABELS[lang].get(category, channel)
        t = title or f"{icon} [{instance}] {what}" + (f" — {host}" if host else "")
        body = finding_text.text(msg, lang, code, params, plugin=plugin, key=key)
        try:
            from . import address_info
            body = address_info.enrich(body, lang, wait=True)  # a notification may wait a moment for DNS
        except Exception:
            pass
        body = body[:600]
        return t, f"{body}\n{_CATEGORY_LABELS[lang].get(category, channel)} · {_SEVERITY_LABELS[lang].get(sev, sev)}"
    return _f


def notify(key: str, channel: str, host: str, msg: str, severity: str = None,
           kind: str = "incident", cluster: str = "", status: str = None,
           title: str = None, plugin: str = "", localize=None) -> int:
    """Sends a notification to the instance channel and to users' personal targets.

    kind: "incident" (user filters) or "report:<daily|weekly|ai_digest>"
    (user subscription). Returns the number of targets that were sent to.
    """
    from . import user_notify
    throttle_key = f"notify_{key}"
    now_ts = time.time()
    if now_ts - _throttle.get(throttle_key, 0) < _throttle_seconds(channel):
        return 0
    _throttle[throttle_key] = now_ts
    # the dict grew without limit (key per problem_key) — drop locks older than
    # the longest throttle window, they would never silence anything anyway
    if len(_throttle) > 500:
        _cutoff = now_ts - max(_THROTTLE_BY_SEV.values() or [14400])
        for _k in [k for k, v in _throttle.items() if v < _cutoff]:
            _throttle.pop(_k, None)

    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    sev = user_notify.derive_severity(channel, severity, status)
    if kind.startswith("report:"):
        title = title or f"📊 [{instance}] {kind[7:].replace('_', ' ')}"
        body = msg[:3500]
    elif key.startswith(("souhrn_", "autonomy_")):
        body = msg[:3500]
    else:
        title = title or None
        body = None
    # Incident: title and text in the recipient's language (category, severity, sentence
    # from the finding_text catalogue). The finding's code and parameters are in the issue details.
    # localize: optional function lang -> (title, text) from the caller (summaries)
    _loc = localize or (_localize(key, channel, host, msg, sev, instance, title) if body is None else None)
    if _loc:
        title, body = _loc("cs")

    results = []
    # Instance channel: categories are chosen by the admin in config notify_channels.
    if kind.startswith("report:") or channel.lower() in getattr(config, 'NOTIFY_CHANNELS', ()):
        results.append(_with_retry(notify_log.wrap_logged(_send_teams, "*", "teams", kind, channel, sev),
                                   title, body, channel, instance))
    try:
        targets = user_notify.recipients(kind, channel, sev, host, cluster, plugin=plugin)
    except Exception as e:
        logger.warning(f"Notifier: recipient selection failed: {e}")
        targets = []
    if not kind.startswith("report:"):
        try:
            user_notify.add_to_digest(channel, sev, host, cluster, plugin, title, body, lok=_loc)
        except Exception as e:
            logger.warning(f"Notifier: adding to the daily digest failed: {e}")
    for _u, _target_type, fn in targets:
        fn = notify_log.wrap_logged(fn, _u, _target_type, kind, channel, sev)
        if kind.startswith("report:"):
            results.append(_with_retry(fn, title, body))
        else:
            t_u, b_u = title, body
            if _loc:
                try:
                    t_u, b_u = _loc(user_notify.load_settings(_u).get("lang", "cs"))
                except Exception:
                    pass
            results.append(_send_to_target((_u, _target_type), fn, t_u, b_u, sev))
    # The throttle is set in advance (so concurrent alerts do not get through), but when
    # absolutely all targets failed, we must not silence the alert for 15-60 min.
    if results and not any(results):
        _throttle.pop(throttle_key, None)
        logger.warning(f"Notifier: no target succeeded for '{key}' — throttle released, retry running")
    return len(results)


# ── Summary of automatically resolved findings ───────────────────────────────
# Every "no longer happening / resolved" used to arrive as a separate notification, so
# nightly updates on ten servers meant ten messages. Now they are collected
# for the duration of the window and one message goes out for all servers.
RESOLVED_SUMMARY_WINDOW_S = 600
_resolved_summary: list = []
_resolved_summary_lock = threading.Lock()
_resolved_summary_timer = None


def add_to_resolved_summary(host: str, what: str, channel: str = "security") -> None:
    """Queues an automatically resolved finding into the summary message."""
    global _resolved_summary_timer
    with _resolved_summary_lock:
        _resolved_summary.append((channel, host, what))
        if _resolved_summary_timer is None:
            _resolved_summary_timer = threading.Timer(RESOLVED_SUMMARY_WINDOW_S, send_resolved_summary)
            _resolved_summary_timer.daemon = True
            _resolved_summary_timer.start()


def send_resolved_summary() -> int:
    """Sends the collected items as one message. Returns the number of items."""
    global _resolved_summary_timer
    with _resolved_summary_lock:
        items, _resolved_summary[:] = list(_resolved_summary), []
        _resolved_summary_timer = None
    if not items:
        return 0
    from . import finding_text
    hosts = sorted({h for _, h, _ in items})
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _loc(lang):
        en = lang == "en"
        lines = [f"• {h}: {finding_text.detector_name(what, lang)}" for _, h, what in items[:40]]
        if len(items) > 40:
            lines.append(f"… and {len(items) - 40} more" if en else f"… a dalších {len(items) - 40}")
        t = (f"✅ [{instance}] Resolved automatically: {len(items)} on {len(hosts)} servers" if en
             else f"✅ [{instance}] Automaticky vyřešeno: {len(items)} na {len(hosts)} serverech")
        return t, "\n".join(lines)
    channel_name = "security" if any(ch == "security" for ch, _, _ in items) else items[0][0]
    t_cs, b_cs = _loc("cs")
    notify(f"souhrn_vyreseno_{int(time.time())}", channel_name, ", ".join(hosts[:5]),
           b_cs, severity="low", title=t_cs, localize=_loc)
    return len(items)


# ── Daily digest of personal notifications ────────────────────────────────────
def _digest_worker():
    """Once a day at NOTIFY_DIGEST_HOUR sends the collected digests (user_notify)."""
    from datetime import datetime
    while True:
        time.sleep(300)
        try:
            now = datetime.now()
            if now.hour < int(getattr(config, 'NOTIFY_DIGEST_HOUR', 8)):
                continue
            from . import user_notify
            from .state_agents import get_setting, set_setting
            today = now.strftime('%Y-%m-%d')
            if get_setting('notify_digest.sent') == today:
                continue
            set_setting('notify_digest.sent', today)
            n = user_notify.send_digests()
            if n:
                logger.info(f"Notifier: daily digest sent to {n} users")
            if now.day == 1:
                m = user_notify.remind_ignored()
                if m:
                    logger.info(f"Notifier: reminder of ignored findings sent to {m} users")
        except Exception as e:
            logger.warning(f"Notifier: daily digest failed: {e}")


threading.Thread(target=_digest_worker, daemon=True, name="NotifyDigest").start()


# Backward compatibility for old calls.
def send_notification(key: str, channel: str, host: str, msg: str) -> None:
    notify(key, channel, host, msg)


# ── Instance channels ─────────────────────────────────────────────────────────

def _send_teams(title: str, body: str, channel: str, instance: str) -> None:
    if not getattr(config, 'TEAMS_ENABLED', False):
        return
    channels = getattr(config, 'TEAMS_CHANNELS', {})
    # No fallback to the FIRST webhook found: reports then ended up in a random
    # channel. The channel's own webhook, then explicitly 'all'/'default', otherwise nothing.
    ch_url = (channels.get(channel) or channels.get('all') or channels.get('default'))
    if not ch_url:
        logger.debug(f"Teams: channel '{channel}' has no webhook and there is no 'all'/'default'")
        return
    try:
        requests.post(ch_url,
                      json={"poster": instance, "location": "Alert",
                            "body": {"messageBody": f"**{title}**\n{body}"}},
                      headers={"Content-Type": "application/json"}, timeout=8)
    except Exception as e:
        logger.warning(f"Teams notify failed: {e}")
        raise   # 362: propagate to _with_retry, otherwise the retry queue is dead
