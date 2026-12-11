import secrets as _secrets
import hmac as _hmac
import hashlib as _hashlib
from flask import Blueprint, request, jsonify, g
from ..auth import requires_auth
from .. import state, config, utils
import logging
from datetime import datetime, timezone


_used_nonces: dict = {}  # 243: replay ochrana
_WARNED_NO_TOKEN = False  # varování o chybějícím inbound tokenu logovat jen jednou

def _verify_webhook_auth() -> bool:
    """237+243: Token/HMAC auth + replay ochrana přes timestamp."""
    import time as _t
    expected_token = getattr(config, 'INBOUND_WEBHOOK_TOKEN', '')
    if not expected_token:
        # BEZPEČNOST: dřív se vracelo True → 4 inbound endpointy (/api/inbound/
        # webhook|grafana|alertmanager|zabbix) byly bez tokenu ZCELA otevřené a
        # kdokoli mohl vkládat plně řízená data do tabulky problems (vstup pro
        # stored XSS). Bez nastaveného tokenu je příjem zakázán.
        global _WARNED_NO_TOKEN
        if not _WARNED_NO_TOKEN:
            logger.warning(
                "Inbound webhooky odmítnuty: v config.yaml chybí inbound_webhook.token. "
                "Nastav ho a posílej ho jako ?token=<token> v URL, nebo podepiš tělo "
                "HMAC-SHA256 (hlavička X-Hub-Signature-256)."
            )
            _WARNED_NO_TOKEN = True
        return False

    # 243: Replay ochrana — X-Webhook-Timestamp nesmí být starší než 5 min
    ts_header = request.headers.get('X-Webhook-Timestamp', '')
    if ts_header:
        try:
            ts = int(ts_header)
            if abs(_t.time() - ts) > 300:
                return False
        except ValueError:
            return False
        # Nonce musí rozlišit dva RŮZNÉ alerty ve stejné sekundě — dřív byl klíč
        # jen token+timestamp, takže Grafana/Alertmanager posílající dva alerty
        # naráz dostaly na druhý 401 a alert se tiše zahodil. Otisk těla to řeší
        # a zároveň zachová ochranu proti přehrání identického požadavku.
        import hashlib as _hl
        _body_fp = _hl.sha256(request.get_data() or b'').hexdigest()[:16]
        nonce_key = f"{expected_token[:8]}:{ts_header}:{_body_fp}"
        now = _t.time()
        if nonce_key in _used_nonces:
            return False
        _used_nonces[nonce_key] = now
        for k in list(_used_nonces):
            if now - _used_nonces[k] > 600:
                del _used_nonces[k]

    # 1. Token v query stringu
    token = request.args.get('token', '')
    if token and _secrets.compare_digest(token, expected_token):
        return True
    # 2. HMAC-SHA256 (GitHub / Alertmanager styl)
    sig_header = request.headers.get('X-Hub-Signature-256', '')
    if sig_header.startswith('sha256='):
        body = request.get_data()
        expected_sig = 'sha256=' + _hmac.new(
            expected_token.encode(), body, _hashlib.sha256
        ).hexdigest()
        if _secrets.compare_digest(sig_header, expected_sig):
            return True
    return False

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service):
    bp = Blueprint('integrations', __name__)

    @bp.route('/api/integrations/<name>/status', methods=['GET'])
    @requires_auth
    def api_integration_status(name):
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400
        if name == 'mqtt':
            connected = utils.mqtt_manager.connected if hasattr(utils, 'mqtt_manager') else False
            return jsonify({
                "enabled": getattr(config, 'MQTT_ENABLED', False),
                "connected": connected,
                # Bez teto informace vypada chybejici knihovna stejne jako
                # nedostupny broker — a resi se uplne jinak.
                "library_available": getattr(utils, 'MQTT_AVAILABLE', False),
                "host": getattr(config, 'MQTT_HOST', ''),
                "port": getattr(config, 'MQTT_PORT', 1883),
                "user": getattr(config, 'MQTT_USER', '') or '',
                "topic_prefix": getattr(config, 'MQTT_TOPIC_PREFIX', 'sentinel'),
            })
        elif name == 'teams':
            channels = getattr(config, 'TEAMS_CHANNELS', {})
            channel_names = [k for k, v in channels.items() if k not in ('enabled',) and isinstance(v, str) and v]
            general_wh = channels.get('general', '') if isinstance(channels, dict) else ''
            return jsonify({
                "enabled": getattr(config, 'TEAMS_ENABLED', False),
                "channels": channel_names,
                "channels_count": len(channel_names),
                "general_webhook": general_wh,
            })
        elif name == 'smtp':
            # SMTP je server instance pro osobni e-maily uzivatelu, ne kanal.
            return jsonify({
                "enabled": bool(getattr(config, 'SMTP_HOST', '')),
                "host": getattr(config, 'SMTP_HOST', ''),
                "port": getattr(config, 'SMTP_PORT', 587),
                "user": getattr(config, 'SMTP_USER', '') or '',
                "from": getattr(config, 'SMTP_FROM', ''),
            })

    @bp.route('/api/integrations/<name>/toggle', methods=['POST'])
    @requires_auth
    def api_integration_toggle(name):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        var_map = {
            'teams': 'TEAMS_ENABLED',
            'mqtt': 'MQTT_ENABLED',
        }
        if name not in var_map:
            return jsonify({"error": "Unknown integration"}), 400
        try:
            var = var_map[name]
            current = bool(getattr(config, var, False))
            new_val = not current
            # Apply in-memory — no /etc write needed
            setattr(config, var, new_val)
            # Persist to DB so the toggle survives restarts
            state.set_setting(f"integration.{name}", '1' if new_val else '0')
            service.log_event("integration_toggle", f"Integration {name} set to {new_val}", user=g.username)
            return jsonify({"status": "ok", "enabled": new_val})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/integrations/<name>/save', methods=['POST'])
    @requires_auth
    def api_integration_save(name):
        """Save configuration for an integration directly to memory + YAML."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400

        import yaml as _yaml
        data = request.json or {}

        def _s(k): v = data.get(k); return str(v).strip() if v is not None else None
        def _b(k): v = data.get(k); return bool(v) if v is not None else None
        def _i(k):
            try: return int(data[k]) if k in data else None
            except Exception: return None

        # (config_attr, value, yaml_path_list)
        updates = []

        if name == 'mqtt':
            if _b('enabled') is not None: updates.append(('MQTT_ENABLED', _b('enabled'), ['mqtt','enabled']))
            if _s('host'): updates.append(('MQTT_HOST', _s('host'), ['mqtt','host']))
            if _i('port'): updates.append(('MQTT_PORT', _i('port'), ['mqtt','port']))
            if _s('user') is not None: updates.append(('MQTT_USER', _s('user'), ['mqtt','user']))
            if _s('topic_prefix'): updates.append(('MQTT_TOPIC_PREFIX', _s('topic_prefix'), ['mqtt','topic_prefix']))
            if _s('pass'): updates.append(('MQTT_PASS', _s('pass'), ['mqtt','pass']))
        elif name == 'teams':
            if _b('enabled') is not None: updates.append(('TEAMS_ENABLED', _b('enabled'), ['teams_channels','enabled']))
            if _s('webhook_url') is not None: updates.append(('_TEAMS_GENERAL', _s('webhook_url'), ['teams_channels','general']))
        elif name == 'smtp':
            if _s('host') is not None: updates.append(('SMTP_HOST', _s('host'), ['smtp','host']))
            if _i('port'): updates.append(('SMTP_PORT', _i('port'), ['smtp','port']))
            if _s('user') is not None: updates.append(('SMTP_USER', _s('user'), ['smtp','user']))
            if _s('password') is not None: updates.append(('SMTP_PASS', _s('password'), ['smtp','pass']))
            if _s('from') is not None: updates.append(('SMTP_FROM', _s('from'), ['smtp','from']))

        if not updates:
            return jsonify({"status": "error", "message": "Žádné změny k uložení"}), 400

        # Apply in-memory
        for attr, val, _ in updates:
            if attr == '_TEAMS_GENERAL':
                tc = getattr(config, 'TEAMS_CHANNELS', {})
                if isinstance(tc, dict): tc['general'] = val
                config.TEAMS_CHANNELS = tc
            else:
                setattr(config, attr, val)

        # Persist to YAML
        cfg_path = str(config.CONFIG_PATH)
        try:
            with open(cfg_path, 'r') as f:
                cfg_yaml = _yaml.safe_load(f) or {}
            for _, val, path in updates:
                node = cfg_yaml
                for p in path[:-1]:
                    if p not in node or not isinstance(node[p], dict):
                        node[p] = {}
                    node = node[p]
                node[path[-1]] = val
            with open(cfg_path, 'w') as f:
                _yaml.dump(cfg_yaml, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
        except Exception as e:
            return jsonify({"status": "warning", "message": f"Uloženo v paměti, soubor selhal: {e}"})

        service.log_event("integration_save", f"Integration {name} config saved", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/integrations/<name>/test', methods=['POST'])
    @requires_auth
    def api_integration_test(name):
        """Send a real test notification through the given integration (bypasses enabled flag)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        allowed = {'teams', 'mqtt', 'smtp'}
        if name not in allowed:
            return jsonify({"error": "Unknown integration"}), 400

        test_msg = f"✅ Sentinel test — integrace {name} funguje. ({config.INSTANCE_NAME})"
        try:
            if name == 'teams':
                channels = getattr(config, 'TEAMS_CHANNELS', {})
                sent_to = []
                for ch, url in channels.items():
                    if ch == 'enabled' or not isinstance(url, str) or not url:
                        continue
                    import requests as _req
                    _req.post(url, json={"poster": "Sentinel", "location": "Channel",
                                         "body": {"messageBody": test_msg}},
                              headers={"Content-Type": "application/json"}, timeout=10)
                    sent_to.append(ch)
                if not sent_to:
                    return jsonify({"status": "error", "reply": "Žádné nakonfigurované kanály."})
                return jsonify({"status": "ok", "reply": f"Odesláno do: {', '.join(sent_to)}"})

            elif name == 'mqtt':
                mgr = getattr(utils, 'mqtt_manager', None)
                if not mgr or not mgr.connected:
                    return jsonify({"status": "error", "reply": "MQTT není připojeno."})
                mgr.publish("test", {"message": test_msg, "source": "sentinel-test"})
                return jsonify({"status": "ok", "reply": f"Zpráva publikována na {config.MQTT_TOPIC_PREFIX}/…/test"})

            # SMTP: testovaci e-mail na adresu prihlaseneho uzivatele.
            elif name == 'smtp':
                from .. import user_notify
                adresa = user_notify.nacti(g.username).get("email")
                if not adresa:
                    return jsonify({"status": "error",
                                    "reply": "Nejdřív si v Moje notifikace nastav e-mail — test jde na něj."})
                user_notify.posli_email(adresa, "Sentinel Test", test_msg)
                return jsonify({"status": "ok", "reply": f"Email odeslán na {adresa}"})

        except Exception as e:
            return jsonify({"status": "error", "reply": str(e)})

    # ── Autonomie ─────────────────────────────────────────────────────────
    @bp.route('/api/autonomy', methods=['GET'])
    @requires_auth
    def api_autonomy():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import autonomy
        if not autonomy.zapnuto():
            return jsonify({"error": "Autonomie není v konfiguraci zapnutá"}), 404
        u = autonomy._upd()
        return jsonify({
            "enabled": True,
            "updates": {"enabled": autonomy.aktualizace_zapnuty(),
                        "exclude_hosts": u.get("exclude_hosts") or [],
                        "cooldown_hours": u.get("cooldown_hours", 6),
                        "max_hosts_per_run": u.get("max_hosts_per_run", 10)},
            "history": autonomy.historie(int(request.args.get("limit", 200))),
        })

    # ── Osobni notifikace (per uzivatel) ──────────────────────────────────
    # Nahrazuji globalni prepinace kanalu: ty platily pro vsechny, takze kdyz
    # si je kdokoli prepnul, prepnul je ostatnim.
    def _smi_notifikace():
        return g.user_role in ('admin', 'superadmin')

    @bp.route('/api/me/notify', methods=['GET'])
    @requires_auth
    def api_me_notify_get():
        if not _smi_notifikace():
            return jsonify({"error": "Forbidden"}), 403
        from .. import user_notify
        s = user_notify.nacti(g.username)
        s["smtp_ready"] = bool(getattr(config, 'SMTP_HOST', ''))
        s["crypto_ready"] = user_notify._fernet() is not None
        s["root_visible"] = (g.user_role in ('admin', 'superadmin'))
        s["options"] = {"categories": list(user_notify.KATEGORIE),
                        "severities": list(user_notify.ZAVAZNOSTI),
                        "reports": list(user_notify.REPORTY)}
        return jsonify(s)

    @bp.route('/api/notify_log', methods=['GET'])
    @requires_auth
    def api_notify_log():
        """Odeslane notifikace: admin vidi sve a kanal instance, superadmin vse (?all=1)."""
        if not _smi_notifikace():
            return jsonify({"error": "Forbidden"}), 403
        from .. import notify_log
        vse = request.args.get('all') == '1' and g.user_role == 'superadmin'
        try:
            limit = int(request.args.get('limit', 200))
        except ValueError:
            limit = 200
        return jsonify({"items": notify_log.vypis(None if vse else g.username,
                                                  jen_chyby=request.args.get('failed') == '1', limit=limit),
                        "can_all": g.user_role == 'superadmin'})

    @bp.route('/api/me/notify', methods=['POST'])
    @requires_auth
    def api_me_notify_save():
        if not _smi_notifikace():
            return jsonify({"error": "Forbidden"}), 403
        from .. import user_notify
        data = request.get_json(silent=True) or {}
        normal = user_notify._normalizuj(data)
        e = user_notify.chyby(normal)
        if e:
            return jsonify({"status": "error", "errors": e}), 400
        try:
            out = user_notify.uloz(g.username, g.user_role, data)
        except (ValueError, RuntimeError) as ex:
            return jsonify({"status": "error", "errors": [str(ex)]}), 400
        service.log_event("user_notify_save", f"Notifikace uzivatele {g.username} ulozeny",
                          user=g.username)
        return jsonify({"status": "ok", "settings": out})

    @bp.route('/api/me/notify/detectors', methods=['GET'])
    @requires_auth
    def api_me_notify_detectors():
        if not _smi_notifikace():
            return jsonify({"error": "Forbidden"}), 403
        from .. import user_notify
        return jsonify(user_notify.detektory(g.user_role))

    @bp.route('/api/me/notify/test', methods=['POST'])
    @requires_auth
    def api_me_notify_test():
        if not _smi_notifikace():
            return jsonify({"error": "Forbidden"}), 403
        from .. import user_notify
        cil = (request.get_json(silent=True) or {}).get("target", "")
        try:
            return jsonify({"status": "ok", "reply": user_notify.test(g.username, cil)})
        except Exception as ex:
            return jsonify({"status": "error", "reply": str(ex)[:300]})

    @bp.route('/api/inbound/grafana', methods=['POST'])
    def api_inbound_grafana():
        """184: Příjem Grafana alert webhooků (legacy i unified alerting)."""
        if not _verify_webhook_auth():
            return jsonify({"status": "unauthorized"}), 401
        data = request.get_json(silent=True) or {}
        processed = 0

        # Unified alerting (Grafana v8+) — má "alerts" pole
        alerts = data.get('alerts')
        if isinstance(alerts, list):
            for alert in alerts:
                labels = alert.get('labels', {})
                annotations = alert.get('annotations', {})
                fingerprint = alert.get('fingerprint', '')
                alertname = labels.get('alertname', 'grafana_alert')
                instance = labels.get('instance', labels.get('job', 'grafana'))
                severity = labels.get('severity', 'warning').lower()
                summary = annotations.get('summary', annotations.get('description', alertname))
                status = alert.get('status', 'firing').lower()
                key = f"GRAFANA|{instance}|{alertname}|{fingerprint[:8] or 'x'}"
                channel = 'security' if severity in ('critical', 'error') else 'agent'
                if status == 'resolved':
                    state.mark_resolved(key, reason='source_recovered')
                else:
                    state.save_problem(key, {
                        "status": "active", "channel_type": channel,
                        "host": instance, "plugin_name": f"grafana_{alertname.lower()}",
                        "last_line": f"[Grafana] {summary}"[:300],
                        "severity": severity if severity in ('low','medium','high','critical') else None,
                        "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                    })
                processed += 1
        else:
            # Legacy Grafana webhook
            state_str = data.get('state', 'alerting').lower()
            rule = data.get('ruleName', data.get('title', 'grafana_alert'))
            msg = data.get('message', '') or ', '.join(
                f"{m['metric']}={m['value']}" for m in data.get('evalMatches', [])
            ) or rule
            key = f"GRAFANA|grafana|{rule}"
            if state_str == 'ok':
                state.mark_resolved(key, reason='source_recovered')
            else:
                state.save_problem(key, {
                    "status": "active", "channel_type": "agent",
                    "host": "grafana", "plugin_name": "grafana_alert",
                    "last_line": f"[Grafana] {msg}"[:300],
                    "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                })
            processed = 1

        service.log_event("grafana_inbound", f"alerts={processed}", level=logging.DEBUG)
        return jsonify({"status": "ok", "processed": processed})

    @bp.route('/api/inbound/alertmanager', methods=['POST'])
    def api_inbound_alertmanager():
        """194: Příjem Prometheus AlertManager webhooků."""
        if not _verify_webhook_auth():
            return jsonify({"status": "unauthorized"}), 401
        data = request.get_json(silent=True) or {}
        alerts = data.get('alerts', [])
        processed = 0
        for alert in alerts:
            labels = alert.get('labels', {})
            annotations = alert.get('annotations', {})
            alertname = labels.get('alertname', 'am_alert')
            instance = labels.get('instance', labels.get('job', 'alertmanager'))
            severity = labels.get('severity', 'warning').lower()
            summary = annotations.get('summary', annotations.get('description', alertname))
            fingerprint = alert.get('fingerprint', '')
            status = alert.get('status', 'firing').lower()
            key = f"AM|{instance}|{alertname}|{fingerprint[:8] or 'x'}"
            channel = 'security' if severity in ('critical', 'error') else 'agent'
            if status == 'resolved':
                state.mark_resolved(key, reason='source_recovered')
            else:
                state.save_problem(key, {
                    "status": "active", "channel_type": channel,
                    "host": instance, "plugin_name": f"am_{alertname.lower()}",
                    "last_line": f"[AlertManager] {summary}"[:300],
                    "severity": severity if severity in ('low','medium','high','critical') else None,
                    "missing_count": 0, "last_seen": datetime.now(timezone.utc).isoformat(),
                })
            processed += 1
        service.log_event("alertmanager_inbound", f"alerts={processed}", level=logging.DEBUG)
        return jsonify({"status": "ok", "processed": processed})

    @bp.route('/api/inbound/webhook', methods=['POST'])
    def api_inbound_webhook():
        if not _verify_webhook_auth():
            return jsonify({"status": "unauthorized"}), 401
        data = request.get_json(silent=True) or {}
        # Mapování: source, title/message, severity, host, plugin
        host = str(data.get('host') or data.get('labels', {}).get('instance', 'external') or 'external')
        plugin = str(data.get('plugin') or data.get('labels', {}).get('alertname', 'inbound_webhook') or 'inbound_webhook')
        msg = str(data.get('message') or data.get('annotations', {}).get('summary', '') or data.get('title', '') or 'Inbound alert')
        severity = str(data.get('severity') or data.get('labels', {}).get('severity', '') or '').lower()
        channel = 'security' if severity in ('critical', 'error') else 'agent'
        key = f"INBOUND|{host}|{plugin}"
        status = str(data.get('status', 'active')).lower()
        if status in ('resolved', 'ok', 'firing') and status == 'resolved':
            state.mark_resolved(key, reason='source_recovered')
            return jsonify({"status": "ok", "action": "resolved"})
        state.save_problem(key, {
            "status": "active",
            "last_line": msg[:300],
            "channel_type": channel,
            "plugin_name": plugin,
            "host": host,
            "severity": severity if severity in ('low', 'medium', 'high', 'critical') else None,
            "missing_count": 0,
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "source": "inbound_webhook",
            "raw_payload": __import__('json').dumps(data)[:500],
        })
        return jsonify({"status": "ok", "key": key})

    @bp.route('/api/inbound/zabbix', methods=['POST'])
    def api_inbound_zabbix():
        """325: Příjem Zabbix alert webhooků (JSON formát Zabbix Media Type Webhook)."""
        if not _verify_webhook_auth():
            return jsonify({"status": "unauthorized"}), 401
        data = request.get_json(silent=True) or {}

        # Zabbix webhook posílá flat JSON s klíči: host, hostname, trigger_name,
        # trigger_status, trigger_severity, trigger_description, event_value (1=PROBLEM, 0=OK)
        host = str(data.get('hostname') or data.get('host') or 'zabbix')
        trigger = str(data.get('trigger_name') or data.get('name') or 'zabbix_alert')
        status = str(data.get('trigger_status') or data.get('event_value') or 'PROBLEM').upper()
        severity = str(data.get('trigger_severity') or data.get('severity') or '').lower()
        desc = str(data.get('trigger_description') or data.get('message') or trigger)
        event_id = str(data.get('event_id') or data.get('eventid') or 'z')
        key = f"ZABBIX|{host}|{trigger[:40]}|{event_id[:8]}"

        sev_map = {'disaster': 'critical', 'high': 'high', 'average': 'medium',
                   'warning': 'low', 'information': 'low', 'not classified': 'low'}
        norm_sev = sev_map.get(severity, None)
        channel = 'security' if norm_sev == 'critical' else 'agent'

        if status in ('OK', '0', 'RESOLVED'):
            state.mark_resolved(key, reason='source_recovered')
            return jsonify({"status": "ok", "action": "resolved"})

        state.save_problem(key, {
            "status": "active", "channel_type": channel,
            "host": host, "plugin_name": f"zabbix_{trigger[:30].lower().replace(' ', '_')}",
            "last_line": f"[Zabbix] {trigger}: {desc}"[:300],
            "severity": norm_sev, "missing_count": 0,
            "last_seen": datetime.now(timezone.utc).isoformat(),
        })
        service.log_event("zabbix_inbound", f"host={host} trigger={trigger}", level=logging.DEBUG)
        return jsonify({"status": "ok", "key": key})

    return bp
