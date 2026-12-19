"""Aegis network sensor: ingest from the sensor daemon and reads for the UI.

The sensor authenticates with the token of its host in the agents table
(X-Aegis-Token), so revoking the agent revokes the sensor too. Commands go
back only in the ingest response and only from a fixed list (rules update);
suppressing a signature is applied here in Sentinel, not on the sensor.
"""
import html
import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request

from .. import address_info, aegis_block, state, state_aegis, utils
from ..auth import int_param, requires_auth

ONLINE_SECONDS = 180
QUIET_HOURS = 6
# Categories (classtype descriptions) that make a finding critical.
CRITICAL_CATEGORIES = aegis_block.CRITICAL_CATEGORIES
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$")
_quiet_lock = threading.Lock()
_quiet_last = [0.0]


def _admin():
    return getattr(g, "user_role", "") in ("admin", "superadmin")


def _forbidden():
    return jsonify({"error": "forbidden"}), 403


def _info(ip):
    try:
        return address_info.info(ip) if ip else None
    except Exception:
        return None


def _finding_severity(alerts):
    cats = {str(a.get("category") or "").lower() for a in alerts}
    if any(c in CRITICAL_CATEGORIES for c in cats):
        return "critical"
    return "warning"


def _save_findings(host, new_alerts):
    """One finding per signature: only severity 1 (ET "major") alerts."""
    by_sid = defaultdict(list)
    for a in new_alerts:
        if a.get("sid") is not None and a.get("severity") == 1:
            by_sid[a["sid"]].append(a)
    now = datetime.now(timezone.utc).isoformat()
    kanal = utils.channel_for_plugin("aegis_ids")
    for sid, items in by_sid.items():
        last = items[-1]
        pairs = sorted({"%s → %s%s" % (a.get("src_ip"), a.get("dest_ip"),
                                       ":%s" % a["dest_port"] if a.get("dest_port") else "")
                        for a in items})
        msg = "IDS: %s — %s%s (%d×)" % (
            str(last.get("signature") or "")[:200], ", ".join(pairs[:3]),
            " (+%d)" % (len(pairs) - 3) if len(pairs) > 3 else "", len(items))
        state.save_problem("AEGIS|%s|sid:%s" % (host, sid), {
            "status": "active",
            "channel_type": kanal,
            "host": host,
            "last_line": msg,
            "plugin_name": "aegis_ids",
            "db_severity": _finding_severity(items),
            "last_seen": now,
            "missing_count": 0,
            "params": {"sid": sid, "signature": last.get("signature"), "category": last.get("category"),
                       "src_ip": last.get("src_ip"), "dest_ip": last.get("dest_ip"),
                       "dest_port": last.get("dest_port"), "count": len(items), "alert_id": last.get("id")},
        })


def _resolve_quiet():
    with _quiet_lock:
        if time.time() - _quiet_last[0] < 600:
            return
        _quiet_last[0] = time.time()
    for key in state_aegis.quiet_issue_keys(QUIET_HOURS):
        state.resolve_problem(key, reason="aegis_quiet")


def create_blueprint(service):
    bp = Blueprint("aegis", __name__)
    aegis_block.set_ai(service.execute_ollama)

    @bp.route("/api/aegis/ingest", methods=["POST"])
    def aegis_ingest():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({"status": "error", "error": "expected a JSON object"}), 400
        host = str(body.get("host") or "").strip()[:128]
        if not _HOST.match(host):
            return jsonify({"status": "error", "error": "invalid host"}), 400
        token = request.headers.get("X-Aegis-Token") or ""
        if not token or not state.verify_agent_token(host, token):
            utils.log_message("[aegis] unauthorized report from %s" % host)
            return jsonify({"status": "unauthorized"}), 401
        new_alerts, commands = state_aegis.ingest(host, body)
        try:
            _save_findings(host, new_alerts)
            _resolve_quiet()
            aegis_block.process_async(host, new_alerts)
        except Exception as e:
            state.logger.error("aegis findings: %s" % e)
        reply = {"status": "ok", "alerts": len(new_alerts), "commands": commands}
        try:
            bl = aegis_block.sensor_reply(body.get("blocklist"))
            if bl is not None:
                reply["blocklist"] = bl
        except Exception as e:
            state.logger.error("aegis blocklist: %s" % e)
        return jsonify(reply)

    # --- reads for the UI ---------------------------------------------

    @bp.route("/api/aegis/overview", methods=["GET"])
    @requires_auth
    def aegis_overview():
        now = datetime.now(timezone.utc)
        sensors = state_aegis.sensors()
        for s in sensors:
            try:
                age = (now - datetime.fromisoformat(s["last_seen"])).total_seconds()
            except (TypeError, ValueError):
                age = None
            s["age"] = age
            s["online"] = age is not None and age < ONLINE_SECONDS
        out = {"sensors": sensors, "online_seconds": ONLINE_SECONDS}
        if _admin():
            out["alerts"] = state_aegis.alert_stats(hours=int_param(request.args.get("hours"), 24, 1, 720))
            out["devices"] = len(state_aegis.devices(days=1))
        return jsonify(out)

    @bp.route("/api/aegis/series", methods=["GET"])
    @requires_auth
    def aegis_series():
        host = str(request.args.get("host") or "")[:128]
        hours = int_param(request.args.get("hours"), 24, 1, 168)
        return jsonify({"host": host, "hours": hours, "points": state_aegis.series(host, hours)})

    @bp.route("/api/aegis/alerts", methods=["GET"])
    @requires_auth
    def aegis_alerts():
        if not _admin():
            return _forbidden()
        a = request.args
        res = state_aegis.alerts(
            hours=int_param(a.get("hours"), 24, 1, 720),
            severity=int_param(a.get("severity"), 0, 0, 3) or None,
            q=str(a.get("q") or "")[:120],
            sid=int_param(a.get("sid"), 0, 0, 2 ** 31) or None,
            ip=str(a.get("ip") or "")[:64],
            include_suppressed=a.get("suppressed") in ("1", "true"),
            group=a.get("group") in ("1", "true"),
            limit=int_param(a.get("limit"), 100, 1, 500),
            offset=int_param(a.get("offset"), 0, 0, 1000000))
        return jsonify(res)

    @bp.route("/api/aegis/alerts/<int:alert_id>", methods=["GET"])
    @requires_auth
    def aegis_alert(alert_id):
        if not _admin():
            return _forbidden()
        a = state_aegis.alert(alert_id)
        if not a:
            return jsonify({"error": "not found"}), 404
        a["src_info"] = _info(a.get("src_ip"))
        a["dest_info"] = _info(a.get("dest_ip"))
        a["block_ip"] = aegis_block.external_ip(a) if aegis_block.configured() else None
        return jsonify(a)

    @bp.route("/api/aegis/alerts/<int:alert_id>/explain", methods=["POST"])
    @requires_auth
    def aegis_explain(alert_id):
        if not _admin():
            return _forbidden()
        a = state_aegis.alert(alert_id)
        if not a:
            return jsonify({"error": "not found"}), 404
        lang = "cs" if (request.get_json(silent=True) or {}).get("lang", "cs") == "cs" else "en"
        prompt = aegis_block.explain_prompt(a, lang)
        reply = service.execute_ollama(prompt, num_ctx=4096, max_tokens=500, lang=lang)
        return jsonify({"reply": html.escape(reply or "")})

    @bp.route("/api/aegis/devices", methods=["GET"])
    @requires_auth
    def aegis_devices():
        if not _admin():
            return _forbidden()
        devs = state_aegis.devices(days=int_param(request.args.get("days"), 1, 1, 7))
        for d in devs:
            d["info"] = _info(d["ip"])
        return jsonify({"devices": devs})

    @bp.route("/api/aegis/devices/<ip>", methods=["GET"])
    @requires_auth
    def aegis_device(ip):
        if not _admin():
            return _forbidden()
        d = state_aegis.device_detail(ip[:64], days=int_param(request.args.get("days"), 1, 1, 7))
        d["info"] = _info(ip)
        for p in d["peers"]:
            p["info"] = _info(p["peer"])
        return jsonify(d)

    @bp.route("/api/aegis/lookup", methods=["GET"])
    @requires_auth
    def aegis_lookup():
        if not _admin():
            return _forbidden()
        q = str(request.args.get("q") or "").strip()
        if not q:
            return jsonify({"error": "missing q"}), 400
        res = state_aegis.lookup(q, days=int_param(request.args.get("days"), 7, 1, 30))
        if res.get("ip"):
            res["info"] = _info(res["ip"])
        return jsonify(res)

    @bp.route("/api/aegis/suppress", methods=["GET"])
    @requires_auth
    def aegis_suppress_list():
        if not _admin():
            return _forbidden()
        return jsonify({"items": state_aegis.suppress_list()})

    @bp.route("/api/aegis/suppress", methods=["POST"])
    @requires_auth
    def aegis_suppress_add():
        if not _admin():
            return _forbidden()
        d = request.get_json(silent=True) or {}
        sid = int_param(d.get("sid"), 0, 1, 2 ** 31)
        if not sid:
            return jsonify({"error": "missing sid"}), 400
        ip = state_aegis._ip(d.get("ip")) if d.get("ip") else ""
        state_aegis.suppress_add(sid, ip, d.get("note"), getattr(g, "username", ""))
        utils.log_message("[aegis] %s suppressed sid %s%s" % (getattr(g, "username", ""), sid,
                                                               " for %s" % ip if ip else ""))
        if not ip:
            for s in state_aegis.sensors():
                key = "AEGIS|%s|sid:%s" % (s["host"], sid)
                if state.get_problem(key):
                    state.resolve_problem(key, reason="aegis_suppressed")
        return jsonify({"status": "ok"})

    @bp.route("/api/aegis/suppress/<int:sup_id>", methods=["DELETE"])
    @requires_auth
    def aegis_suppress_remove(sup_id):
        if not _admin():
            return _forbidden()
        ok = state_aegis.suppress_remove(sup_id)
        utils.log_message("[aegis] %s removed suppression %s" % (getattr(g, "username", ""), sup_id))
        return jsonify({"status": "ok" if ok else "not found"}), (200 if ok else 404)

    @bp.route("/api/aegis/commands", methods=["GET"])
    @requires_auth
    def aegis_commands():
        if not _admin():
            return _forbidden()
        host = str(request.args.get("host") or "")[:128]
        return jsonify({"items": state_aegis.commands(host)})

    @bp.route("/api/aegis/rules_update", methods=["POST"])
    @requires_auth
    def aegis_rules_update():
        if not _admin():
            return _forbidden()
        host = str((request.get_json(silent=True) or {}).get("host") or "")[:128]
        if not any(s["host"] == host for s in state_aegis.sensors()):
            return jsonify({"error": "unknown sensor"}), 404
        cid = state_aegis.command_add(host, "rules_update", getattr(g, "username", ""))
        utils.log_message("[aegis] %s requested rules update on %s" % (getattr(g, "username", ""), host))
        return jsonify({"status": "ok", "id": cid})

    # --- router blocking (through sentinel-alert) -------------------------

    @bp.route("/api/aegis/ha/<action>/<token>", methods=["POST"])
    def aegis_ha_action(action, token):
        """Home Assistant notification actions. Needs both the static key
        (header X-HA-Key = aegis_blocking.ha_key) and the one-time token of
        the notification."""
        if not aegis_block.ha_key_ok(request.headers.get("X-HA-Key")):
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        fn = {"block": aegis_block.use_offer, "unblock": aegis_block.unblock_offer,
              "analyze": aegis_block.analyze_offer}.get(action)
        if not fn:
            return jsonify({"ok": False, "error": "unknown action"}), 404
        ok, out = fn(str(token))
        utils.log_message("[aegis] HA action %s: %s" % (action, "ok %s" % out if ok else "refused (%s)" % out))
        if action == "analyze":
            return jsonify({"ok": True} if ok else {"ok": False, "error": out}), (202 if ok else 400)
        return jsonify({"ok": True, "ip": out} if ok else {"ok": False, "error": out}), (200 if ok else 400)

    @bp.route("/api/aegis/blocks", methods=["GET"])
    @requires_auth
    def aegis_blocks():
        if not _admin():
            return _forbidden()
        d = aegis_block.listing()
        d["settings"] = aegis_block.settings()
        for it in d["items"]:
            it["info"] = _info(it["ip"])
        return jsonify(d)

    @bp.route("/api/aegis/blocks", methods=["POST"])
    @requires_auth
    def aegis_block_add():
        if not _admin():
            return _forbidden()
        b = request.get_json(silent=True) or {}
        ip = str(b.get("ip") or "").strip()
        days = aegis_block.settings()["days"] if b.get("days") is None else int_param(b.get("days"), 30, 0, 365)
        ok, err = aegis_block.block(ip, days, "ui", str(b.get("reason") or "")[:300], b.get("sid"),
                                    getattr(g, "username", "") or getattr(g, "user", ""))
        return jsonify({"ok": ok, "error": err}), (200 if ok else 400)

    @bp.route("/api/aegis/blocks/<ip>", methods=["DELETE"])
    @requires_auth
    def aegis_block_remove(ip):
        if not _admin():
            return _forbidden()
        ok, err = aegis_block.unblock(ip, getattr(g, "username", "") or getattr(g, "user", ""))
        return jsonify({"ok": ok, "error": err}), (200 if ok else 400)

    @bp.route("/api/aegis/block_settings", methods=["POST"])
    @requires_auth
    def aegis_block_settings():
        if not _admin():
            return _forbidden()
        return jsonify(aegis_block.save_settings(request.get_json(silent=True) or {}))

    return bp
