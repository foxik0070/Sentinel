"""Audit and forensic analysis — read-only endpoints for a dedicated modal.

All routes are admin-only: the merged overview reveals who logged in when,
from where and what they ran, i.e. more than the individual lists.
"""
import logging

from flask import Blueprint, g, jsonify, request

from .. import state_forensics
from ..auth import int_param, requires_auth

logger = logging.getLogger("sentinel.forensics")

_SOURCES = ('root', 'issues', 'actions', 'logins', 'ai')


def _admin_only():
    return g.user_role in ('admin', 'superadmin')


def _time_window():
    """Optional from-to window (ISO 8601 from the UI). An invalid value is ignored
    and `hours` applies instead. Returns (since, until) as ISO in UTC."""
    from datetime import datetime, timezone
    out = []
    for k in ('since', 'until'):
        v = (request.args.get(k) or '').strip()
        try:
            dt = datetime.fromisoformat(v.replace('Z', '+00:00')) if v else None
            if dt is not None and dt.tzinfo is None:
                dt = dt.astimezone()          # browser time without a zone = local
            out.append(dt.astimezone(timezone.utc).isoformat() if dt else '')
        except ValueError:
            out.append('')
    return out[0], out[1]


def create_blueprint(service):
    bp = Blueprint('forensics', __name__)

    @bp.route('/api/forensics/summary', methods=['GET'])
    @requires_auth
    def forensics_summary():
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        hours = int_param(request.args.get('hours', 24), 24, 1, 24 * 90)
        host = (request.args.get('host') or '').strip()
        since, until = _time_window()
        return jsonify(state_forensics.forensic_summary(host=host, hours=hours, since=since, until=until))

    @bp.route('/api/forensics/timeline', methods=['GET'])
    @requires_auth
    def forensics_timeline():
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        hours = int_param(request.args.get('hours', 24), 24, 1, 24 * 90)
        limit = int_param(request.args.get('limit', 300), 300, 1, 2000)
        host = (request.args.get('host') or '').strip()
        # Source selection: empty = all. An unknown name is dropped so that a
        # typo in the parameter does not show up as an empty axis.
        selected = [s for s in (request.args.get('sources') or '').split(',')
                   if s.strip() in _SOURCES]
        since, until = _time_window()
        events = state_forensics.forensic_timeline(
            host=host, hours=hours, limit=limit,
            sources=tuple(selected) if selected else _SOURCES, since=since, until=until)
        return jsonify({
            "hours": hours, "host": host, "count": len(events), "since": since, "until": until,
            "sources": selected or list(_SOURCES), "events": events,
        })

    @bp.route('/api/forensics/security-log', methods=['GET'])
    @requires_auth
    def forensics_security_log():
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        limit = int_param(request.args.get('limit', 200), 200, 1, 5000)
        host = (request.args.get('host') or '').strip()
        event = (request.args.get('event') or '').strip()
        return jsonify(state_forensics.read_security_log(
            limit=limit, host=host, event=event))

    @bp.route('/api/forensics/auto-response', methods=['GET'])
    @requires_auth
    def forensics_auto_response():
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        limit = int_param(request.args.get('limit', 200), 200, 1, 2000)
        host = (request.args.get('host') or '').strip()
        return jsonify(state_forensics.auto_responses(limit=limit, host=host))

    @bp.route('/api/forensics/search', methods=['GET'])
    @requires_auth
    def forensics_search():
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        hours = int_param(request.args.get('hours', 168), 168, 1, 24 * 90)
        limit = int_param(request.args.get('limit', 50), 50, 1, 500)
        return jsonify(state_forensics.search_all(
            request.args.get('q') or '', hours=hours, limit=limit))

    @bp.route('/api/forensics/export', methods=['GET'])
    @requires_auth
    def forensics_export():
        """One file with everything for the given window — basis for an incident report."""
        if not _admin_only():
            return jsonify({"error": "Forbidden"}), 403
        hours = int_param(request.args.get('hours', 24), 24, 1, 24 * 90)
        host = (request.args.get('host') or '').strip()
        data = state_forensics.incident_bundle(host=host, hours=hours)
        filename = f"incident-{host or 'vse'}-{data['generated'][:10]}.json"
        from flask import Response
        import json as _json
        return Response(
            _json.dumps(data, ensure_ascii=False, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename="{filename}"'})

    return bp
