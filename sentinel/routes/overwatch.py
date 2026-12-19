"""Intake of reports from sentinel-overwatch reporters.

Overwatch sends two things: an INVENTORY (nodes and their states, who is
logged in) and FINDINGS (faults). The inventory goes to its own table so it is
visible even when nothing is wrong; findings are created as issues via
`save_problem`, so channel assignment, ignoring and repeat damping apply to them.

Overwatch changes nothing on the machines and this endpoint sends nothing
back — it is a one-way intake.
"""
from datetime import datetime, timezone

from flask import g, Blueprint, jsonify, request

import hmac
import re
import secrets

from .. import config, state, state_overwatch, utils
from ..auth import int_param, requires_auth

# Cap per report. A cluster can have hundreds of nodes, but not tens of thousands.
MAX_NODES = 5000
MAX_FINDINGS = 200
SEVERITIES = ('info', 'warning', 'critical')


def _clean_text(value, limit):
    return str(value or '').strip()[:limit]


def _safe_part(value, limit=64):
    """Part of an issue key. The pipe separates the parts, so it must not appear in them."""
    t = _clean_text(value, limit)
    return t.replace('|', '_').replace('\n', ' ')


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$")


def _valid_host(h):
    return bool(h and _HOST.match(h))


def _scoped():
    from .. import scope_policy
    a = scope_policy.current()
    return a is not None and a.scope is not None


def _visible_clusters():
    """Clusters a user with a machine scope may see: named by a `cluster:` pattern or reported by a machine they may see."""
    from .. import scope_policy
    names = {c['cluster'] for c in state_overwatch.summary()['clustery']}
    vis = {c for c in names if scope_policy.allow_row(c, c)}
    vis |= {r['cluster'] for r in state_overwatch.reporters() if r.get('cluster') and scope_policy.allow_row(r['host'], r['cluster'])}
    return vis


def create_blueprint(_service):
    bp = Blueprint('overwatch', __name__)

    @bp.route('/api/overwatch/ingest', methods=['POST'])
    def overwatch_ingest():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({'status': 'error', 'error': 'expected a JSON object'}), 400

        host = _safe_part(body.get('host'), 128)
        if not host:
            return jsonify({'status': 'error', 'error': 'missing host'}), 400

        # The token is verified against the agents table so revocation lives in
        # one place. The header takes precedence; the body is accepted for
        # reporters that cannot set headers.
        token = request.headers.get('X-Overwatch-Token') or body.get('token') or ''
        # Auto-registration with the shared token (auto_register_token), same
        # as for agents: a NEW host registers and gets its own token
        # (issued_token in the response); for an already registered host the
        # shared token is no longer valid once it has reported with its own —
        # otherwise anyone with the shared token could impersonate an existing reporter.
        issued = None
        shared = str(getattr(config, 'AUTO_REGISTER_TOKEN', '') or '')
        if token and shared and hmac.compare_digest(str(token), shared):
            if not _valid_host(host):
                return jsonify({'status': 'unauthorized'}), 401
            row = state.agent_token_row(host)
            if row is None:
                issued = secrets.token_hex(32)
                state.register_new_agent(host, issued, category='overwatch')
                utils.log_message('[overwatch] %s auto-registered' % host)
            elif row[1]:
                utils.log_message('[overwatch] shared token for %s, which already has its own — rejected' % host)
                return jsonify({'status': 'unauthorized'}), 401
            else:
                # Registered, own token not used yet: a fresh one is issued instead of
                # handing out the stored one (whoever has the shared token would get
                # it silently). A reporter that already had the old one gets 401 and
                # registers again — visible, not silent.
                issued = secrets.token_hex(32)
                state.register_new_agent(host, issued, category='overwatch')
                utils.log_message('[overwatch] %s: new token issued (shared token, own not used yet)' % host)
        elif not token or not state.verify_agent_token(host, token):
            utils.log_message('[overwatch] unauthorized report from %s' % host)
            return jsonify({'status': 'unauthorized'}), 401
        else:
            state.mark_token_issued(host)

        cluster = _safe_part(body.get('cluster'), 64)
        pass_name = _clean_text(body.get('pas'), 16) or 'rychly'

        nodes = body.get('uzly')
        if nodes is not None and not isinstance(nodes, list):
            return jsonify({'status': 'error', 'error': 'uzly must be a list'}), 400
        findings = body.get('nalezy')
        if findings is not None and not isinstance(findings, list):
            return jsonify({'status': 'error', 'error': 'nalezy must be a list'}), 400

        # 1) Node inventory
        written = 0
        if nodes:
            if not cluster:
                return jsonify({'status': 'error',
                                'error': 'nodes without a cluster cannot be stored'}), 400
            written = state_overwatch.save_nodes(cluster, nodes[:MAX_NODES],
                                                reported_by=host)

        # 2) Findings as issues
        now = datetime.now(timezone.utc).isoformat()
        current = set()
        created = 0
        for n in (findings or [])[:MAX_FINDINGS]:
            if not isinstance(n, dict):
                continue
            finding_key = _safe_part(n.get('klic'), 160)
            if not finding_key:
                continue
            severity = _clean_text(n.get('zavaznost'), 16)
            if severity not in SEVERITIES:
                severity = 'warning'
            message = _clean_text(n.get('zprava'), 2000)

            issue_key = 'OVERWATCH|%s|%s' % (cluster or host, finding_key)
            current.add(issue_key)

            # The first part of the key is the area, used as plugin_name — the
            # channel is assigned by it (utils.channel_for_plugin).
            area = finding_key.split(':')[0] or 'overwatch'
            channel = utils.channel_for_plugin('overwatch_%s' % area)

            state.save_problem(issue_key, {
                'status': 'active',
                'channel_type': channel,
                'host': host,
                'last_line': message,
                'plugin_name': 'overwatch_%s' % area,
                'db_severity': severity,
                'last_seen': now,
                'missing_count': 0,
            })
            created += 1

        # 3) What stopped being reported is resolved — but only in the areas
        #    this report evaluated. Otherwise a fast pass would close the
        #    findings of a slow one just because it did not mention them.
        areas = body.get('oblasti')
        closed = 0
        if isinstance(areas, list) and areas:
            cleaned = [_safe_part(o, 64) for o in areas if o]
            for key in state_overwatch.active_finding_keys(cluster or host, cleaned):
                if key not in current:
                    state.resolve_problem(key, reason='overwatch_recovered')
                    closed += 1

        return jsonify({
            'status': 'ok',
            **({'issued_token': issued} if issued else {}),
            'uzlu': written,
            'nalezu': created,
            'uzavreno': closed,
            'pas': pass_name,
        })

    # --- Reads for the UI -----------------------------------------------
    # The inventory is an infrastructure overview, not security data, so any
    # logged-in user may read it, including viewers.

    @bp.route('/api/overwatch/summary', methods=['GET'])
    @requires_auth
    def overwatch_summary():
        out = state_overwatch.summary()
        if _scoped():
            vis = _visible_clusters()
            out['clustery'] = [c for c in out['clustery'] if c['cluster'] in vis]
            out['uzlu'] = sum(c['uzlu'] for c in out['clustery'])
            out['vadnych'] = sum(c['vadnych'] for c in out['clustery'])
        return jsonify(out)

    @bp.route('/api/overwatch/reporters', methods=['GET'])
    @requires_auth
    def overwatch_reporters():
        rows = state_overwatch.reporters()
        if _scoped():
            from .. import scope_policy
            rows = [r for r in rows if scope_policy.allow_row(r['host'], r.get('cluster'))]
        return jsonify({'reporters': rows})

    @bp.route('/api/overwatch/detail', methods=['GET'])
    @requires_auth
    def overwatch_detail():
        host = _safe_part(request.args.get('host'), 128)
        if not host:
            return jsonify({'error': 'missing host'}), 400
        lang = 'en' if (request.args.get('lang') or 'cs') == 'en' else 'cs'
        if _scoped():
            from .. import scope_policy
            rep = next((r for r in state_overwatch.reporters() if r['host'].lower() == host.lower()), None)
            if not rep or not scope_policy.allow_row(rep['host'], rep.get('cluster')):
                return jsonify({'error': 'Not found'}), 404
        return jsonify(state_overwatch.detail(host, getattr(g, 'user_role', ''), lang))

    @bp.route('/api/overwatch/nodes', methods=['GET'])
    @requires_auth
    def overwatch_nodes():
        cluster = _safe_part(request.args.get('cluster'), 64)
        jen_vadne = request.args.get('jen_vadne') in ('1', 'true', 'yes')
        limit = int_param(request.args.get('limit'), 2000, 1, 20000)
        nodes = state_overwatch.nodes(cluster=cluster, faulty_only=jen_vadne, limit=limit)
        if _scoped():
            vis = _visible_clusters()
            nodes = [n for n in nodes if n['cluster'] in vis]
        if _scoped() and cluster and cluster not in _visible_clusters():
            cluster = ''                         # do not echo a cluster the user may not see
        return jsonify({'count': len(nodes), 'nodes': nodes,
                        'cluster': cluster, 'jen_vadne': jen_vadne})

    return bp
