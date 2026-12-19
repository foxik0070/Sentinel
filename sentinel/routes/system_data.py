"""Routes of the system blueprint: data. Registered from routes/system.py."""
import logging
from flask import request, jsonify, g, Response
from ..auth import requires_auth, int_param
from .. import config

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    # ── Backups and retention (superadmin only) ──────────────────────────
    @bp.route('/api/backups', methods=['GET'])
    @requires_auth
    def api_backups_list():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import backup
        return jsonify({"backups": backup.listing(), "retention": backup.retention_overview(),
                        "schedule": {k: backup._cfg().get(k) for k in ("enabled", "interval_hours", "keep", "include_config")}})

    @bp.route('/api/backups', methods=['POST'])
    @requires_auth
    def api_backups_create():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import backup, audit
        try:
            name = backup.create()
        except Exception as e:
            logger.error(f"backup: {e}")
            return jsonify({"status": "error", "message": "Backup failed"}), 500
        audit.record("config", "backup_create", name, "")
        return jsonify({"status": "ok", "name": name})

    @bp.route('/api/backups/<name>', methods=['GET'])
    @requires_auth
    def api_backups_download(name):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import backup, audit
        p = backup.path_of(name)
        if not p:
            return jsonify({"error": "Not found"}), 404
        audit.record("read", "backup_download", name, "")
        from flask import send_file
        return send_file(p, as_attachment=True, download_name=name)

    @bp.route('/api/backups/<name>', methods=['DELETE'])
    @requires_auth
    def api_backups_delete(name):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import backup, audit
        if not backup.delete(name):
            return jsonify({"status": "error", "message": "Not found"}), 404
        audit.record("config", "backup_delete", name, "")
        return jsonify({"status": "ok"})

    @bp.route('/api/backups/<name>/verify', methods=['POST'])
    @requires_auth
    def api_backups_verify(name):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import backup
        p = backup.path_of(name)
        if not p:
            return jsonify({"error": "Not found"}), 404
        return jsonify(backup.verify(p))

    # ── Audit log (superadmin only) ──────────────────────────────────────
    def _audit_filters():
        a = request.args
        return {"kind": a.get('kind', ''), "actor": a.get('actor', '')[:64], "q": a.get('q', '')[:100], "since": a.get('since', '')[:25]}

    @bp.route('/api/audit', methods=['GET'])
    @requires_auth
    def api_audit_list():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import audit
        try:
            total, rows = audit.query(limit=int_param(request.args.get('limit'), 100, 1, 500), offset=int_param(request.args.get('offset'), 0, 0, 10**9), **_audit_filters())
        except Exception as e:
            logger.error(f"audit query: {e}")
            return jsonify({"error": "Audit unavailable"}), 500
        return jsonify({"total": total, "rows": rows, "kinds": list(audit.KINDS)})

    @bp.route('/api/audit/verify', methods=['GET'])
    @requires_auth
    def api_audit_verify():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import audit
        res = audit.verify()
        audit.record("read", "audit_verify", "", "ok" if res.get("ok") else "BROKEN at #%s" % res.get("bad_id"))
        return jsonify(res)

    @bp.route('/api/audit/export.csv', methods=['GET'])
    @requires_auth
    def api_audit_export():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import audit
        audit.record("read", "audit_export", "", "csv")
        return Response(audit.export_csv(**_audit_filters()), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=audit.csv'})

    @bp.route('/api/admin/prune', methods=['POST'])
    @requires_auth
    def api_admin_prune():
        """313: Manual DB prune."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            from ..state_issues import prune_telemetry, prune_health_snapshots, prune_sentinel_errors, prune_revoked_sessions, prune_stale_sessions
            days = getattr(config, 'DB_RETENTION_DAYS', 2)
            prune_telemetry(days=days)
            prune_health_snapshots(days=30)
            prune_sentinel_errors(days=7)
            prune_revoked_sessions(days=30)
            prune_stale_sessions(hours=24)
            service.log_event("manual_prune", f"retention_days={days}", user=g.username)
            return jsonify({"status": "ok", "message": f"Prune dokončen (retence {days} dní)"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/admin/aggregate_telemetry', methods=['POST'])
    @requires_auth
    def api_admin_aggregate_telemetry():
        """300: Manual telemetry aggregation."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            from ..state_issues import aggregate_telemetry
            hours = int_param((request.json or {}).get('after_hours', 24), 24, 1, 720)
            compressed = aggregate_telemetry(raw_after_hours=hours)
            service.log_event("aggregate_telemetry", f"compressed={compressed}", user=g.username)
            return jsonify({"status": "ok", "compressed_buckets": compressed})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
