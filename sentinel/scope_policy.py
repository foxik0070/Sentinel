"""Which permission and which machine rule every route is under, and the check that enforces it.

Every route must be listed here (tests/test_scope_policy.py fails otherwise): a route nobody classified is CLOSED for a
restricted user, and a new route cannot be added without somebody deciding.

Machine classes (sc):
  N   not machine data; open to any scope
  T   not behind a login (token, own authentication): the check does not apply
  H   the route is about one machine (view argument `hostname`/`host`): a machine outside the scope answers 404
  K   the route is about one finding (view argument `key_b64`): a finding of a machine outside the scope answers 404
  F   the data are filtered by the scope where they are loaded (state.get_active_issues, state.get_all_agents)
  FX  should be filtered but is not yet: closed to a user with a machine scope until it is (phase 2)
  D   cannot be filtered by machine (global summaries, AI over everything, exports, settings): closed to a user with a machine scope
The permission (perm) is the one from permissions.PERMS the route needs, or None (role of the route decides).

COMPLETE says whether the protection is finished (see below); while it is False the feature cannot be switched on by accident
(permissions.enabled needs `user_scope.allow_incomplete`).
"""
import base64
import re

# True: every route is classified, the filtered ones are proved by tests/test_scope_policy.py (a crawl of every GET route as a person and as a key
# with a machine scope), live events and notifications follow the scope. The feature may be switched on by `user_scope.enabled` alone.
COMPLETE = True

# (regex on the Flask rule, perm, sc, methods or None). The first match wins.
RULES = [
    # ── not behind the login: tokens and own authentication ───────────────────────────────────
    (r"^/api/v1/agent/ingest$", None, "T", None), (r"^/api/v1/ingest/bulk$", None, "T", None), (r"^/api/overwatch/ingest$", None, "T", None),
    (r"^/api/aegis/ingest$", None, "T", None), (r"^/api/inbound/", None, "T", None), (r"^/api/ingest/windows$", None, "T", None),
    (r"^/api/aegis/ha/", None, "T", None), (r"^/api/rt/ingest", None, "T", None),
    # ── the user's own things, the page, static files ─────────────────────────────────────────
    (r"^/$", None, "N", None), (r"^/login", None, "N", None), (r"^/logout$", None, "N", None), (r"^/manifest\.webmanifest$", None, "N", None),
    (r"^/sw\.js$", None, "N", None), (r"^/static/", None, "N", None), (r"^/api/2fa/", None, "N", None), (r"^/api/sso/", None, "N", None), (r"^/api/me/", None, "N", None),
    (r"^/api/user/theme$", None, "N", None), (r"^/api/timezone/", None, "N", None), (r"^/api/openapi\.json$", None, "N", None),
    (r"^/api/changelog/?$", None, "N", None), (r"^/api/history/?$", None, "N", None), (r"^/api/channel-colors/?$", None, "N", None),
    (r"^/api/connection/status$", None, "N", None), (r"^/api/docs", None, "N", None),
    # ── findings ──────────────────────────────────────────────────────────────────────────────
    (r"^/api/v1/issues$", "incidents.read", "F", None),
    (r"^/api/v1/status$", "incidents.read", "F", ["GET"]),          # numbers only; machines counted through allow_fn()
    (r"^/api/modal_issues/", "incidents.read", "F", None),
    (r"^/api/issues/<key_b64>/(acknowledge|unacknowledge)$", "incidents.act", "K", None),
    (r"^/api/issues/<key_b64>/(comments|tags)$", "incidents.act", "K", ["POST"]),
    (r"^/api/issues/<key_b64>/(detail|comments|tags|timeline|telemetry_context|fix_attempts|changes|runbook|incident_timeline|depends|blocked_by|similar|markdown|postmortem)$",
     "incidents.read", "K", ["GET"]),
    (r"^/api/issues/<key_b64>/", None, "K", None),                     # administrator actions on one finding: the role decides
    (r"^/api/incidents/?$", "incidents.read", "F", ["GET"]),
    (r"^/api/issues/(meta|comment_counts|triage|history|ignored|with_deps)$", "incidents.read", "F", ["GET"]),
    (r"^/api/issues/tags/", "incidents.read", "F", ["GET"]),
    (r"^/api/digest/changes$", "incidents.read", "F", ["GET"]),        # filtered by machine in sentinel/digest_changes.py
    (r"^/api/issues/", None, "D", None),                               # bulk actions (keys in the body), reorder, delete_all, snooze…
    # ── machines ──────────────────────────────────────────────────────────────────────────────
    (r"^/api/agents/list$", "agents", "F", None),
    (r"^/api/agents/<hostname>/(detail|issues|telemetry|health_history|health_score|health-score-legacy|heartbeat-timeout|labels|thresholds|scheduled_actions|ssh_history|ssh_history/<int:record_id>|ssh_keys)$",
     "agents", "H", ["GET"]),
    (r"^/api/agents/<hostname>/", None, "H", None),                    # administrator actions on one machine
    (r"^/api/agents/(detail|compare|health|geomap)$", "agents", "F", None),
    (r"^/api/agents/", None, "D", None),
    (r"^/api/hosts/<host>/", "agents", "H", None),
    (r"^/api/host/<path:hostname>$", "agents", "H", None),
    (r"^/api/topology/data$", "infra", "F", None),
    # ── vulnerabilities, Security Center ──────────────────────────────────────────────────────
    (r"^/api/vulns/host/<host>$", "vulns", "H", None),
    (r"^/api/security_center/host/<host>(/analyze)?$", "vulns", "H", None),
    (r"^/api/vulns/(overview|cves|cve/<ident>)$", "vulns", "F", None),
    (r"^/api/sbom/cyclonedx$", "vulns", "F", ["GET"]),                  # filtered by machine through allow_fn() in sentinel/sbom.py
    (r"^/api/security_center/?$", "vulns", "F", None),
    (r"^/api/(vulns|security_center)/", None, "D", None),
    # ── root audit, sessions on monitored machines ────────────────────────────────────────────
    (r"^/api/root_audit", "root", "F", None), (r"^/api/ai_sessions$", "root", "F", None),
    # ── infrastructure ────────────────────────────────────────────────────────────────────────
    (r"^/api/overwatch/", "infra", "F", None), (r"^/api/aegis/", "infra", "D", None), (r"^/api/rt/", "infra", "D", None),
    (r"^/api/sentinel-alerts/list$", "infra", "F", None), (r"^/api/sentinel-hw/", "infra", "D", None), (r"^/api/sentinel-alert/", None, "D", None),
    # ── overview, reports ─────────────────────────────────────────────────────────────────────
    (r"^/api/(overview|dashboard|get_status_html|status_check)/?$", "overview", "F", None),
    # Aggregated over all machines in SQL (history, telemetry, SLA, forecasts): not filtered by machine yet, so closed to a machine scope.
    (r"^/api/(predictions|alerts|analytics|reports|health|telemetry)", "reports", "D", None),
    # ── AI, exports, reactions, forensics ─────────────────────────────────────────────────────
    (r"^/api/(chat|analyze|analyze_single_file|analyze_group_complex|correlate|ai|kb/search|rag)(/|$)", "ai", "D", None),
    (r"^/api/incidents/analyze$", "ai", "D", None),
    (r"^/api/export/", "export", "D", None),
    (r"^/api/(v1/actions|actions|agent_proposals)", "reactions", "D", None), (r"^/api/(ssh|ansible)/", "reactions", "D", None),
    (r"^/api/(forensics|search)", "forensics", "D", None),
    # ── administration: the role of the route decides, never open to a machine scope ──────────
    (r"^/api/(v1/allowed-commands|allowlist|config|system|plugins|wiki|patterns|snooze|suppress|runbooks|false_positives|comments|prompts|fix_attempts|ignored|queue|benchmark)", None, "D", None),
    (r"^/api/(apikeys|users|local_users|sessions|audit|backups|gdpr|kb|admin|integrations|notify_log|webhooks|autonomy|dns|sys_info|sys_monitor_html|logs|set_active_log|upload_file|metrics)", None, "D", None),
    (r"^/api/(sentinel-alert|sentinel-hw)", None, "D", None),
    (r"^/metrics$", None, "D", None),
]
_COMPILED = [(re.compile(rx), perm, sc, set(m) if m else None) for rx, perm, sc, m in RULES]


def classify(rule, method="GET"):
    """-> (perm, sc) of the first matching rule, or None when nobody classified the route."""
    for rx, perm, sc, methods in _COMPILED:
        if rx.search(rule) and (methods is None or method.upper() in methods):
            return perm, sc
    return None


def key_host(key_b64):
    """Machine of a finding given by its base64 key; None when it has none (internal findings, tickets) or cannot be told."""
    try:
        pad = "=" * (-len(key_b64) % 4)
        key = base64.urlsafe_b64decode(key_b64 + pad).decode("utf-8", "replace")
    except Exception:                                    # noqa: BLE001
        return None
    return issue_host(key)


def issue_host(issue):
    """Machine of a finding (a key or a loaded problem)."""
    key = issue if isinstance(issue, str) else str(issue.get("key") or "")
    host = "" if isinstance(issue, str) else str(issue.get("host") or "")
    parts = key.split("|")
    if parts[0] in ("AGENT", "SECCENTER", "HW_TREND") and len(parts) > 1 and parts[1]:
        return parts[1]
    if host and host.lower() not in ("sentinel", "unknown", "none"):
        return host
    if isinstance(issue, str):
        try:
            from . import state
            p = state.get_problem(key)
            h = str((p or {}).get("host") or "")
            if h and h.lower() not in ("sentinel", "unknown", "none"):
                return h
        except Exception:                                # noqa: BLE001
            pass
    return None


def guard(access, rule, method, view_args):
    """-> None when the request may go on, else (status, message). `access` is a permissions.Access."""
    if access.unrestricted:
        return None
    found = classify(rule or "", method)
    if found is None:
        return 403, "Forbidden"                          # a route nobody classified is closed
    perm, sc = found
    if perm and not access.has(perm):
        return 403, "Forbidden"
    if access.scope is None or sc in ("N", "T", "F"):
        return None
    va = view_args or {}
    if sc == "H":
        host = va.get("hostname") or va.get("host")
        return None if host and access.allows_host(host) else (404, "Not found")
    if sc == "K":
        host = key_host(str(va.get("key_b64") or ""))
        return None if host and access.allows_host(host) else (404, "Not found")
    return 403, "Forbidden"                              # FX and D


def filter_issues(issues):
    """Applied where findings are loaded: inside a request of a user with a machine scope, only theirs."""
    a = current()
    if a is None or a.scope is None:
        return issues
    return [i for i in issues if (lambda h: bool(h) and a.allows_host(h))(issue_host(i))]


def filter_agents(agents):
    a = current()
    if a is None or a.scope is None:
        return agents
    return [x for x in agents if a.allows_host(x.get("hostname"), x.get("cluster"))]


def may_act():
    """May this request acknowledge, comment and tag findings? An administrator always; others only with the permission
    `incidents.act` explicitly given (the permission replaces the role for these three actions; ignoring and deleting stay with the role)."""
    try:
        from flask import g
        if getattr(g, "user_role", "") in ("admin", "superadmin"):
            return True
        a = getattr(g, "access", None)
        return a is not None and a.perms is not None and a.has("incidents.act")
    except Exception:                                    # noqa: BLE001
        return False


def allow_fn():
    """A predicate `host -> bool` for the machines this request may see, or None when it may see all (pass it as `allow=`)."""
    a = current()
    if a is None or a.scope is None:
        return None
    return a.allows_host


def item_ok(item):
    """A finding-like dict ({key, host}) is visible to this request (a finding without a machine is not, for a machine scope)."""
    a = current()
    if a is None or a.scope is None:
        return True
    h = issue_host(item)
    return bool(h) and a.allows_host(h)


def key_ok(key):
    """A finding key, plain or base64 (as the UI keys its maps), is visible to this request."""
    a = current()
    if a is None or a.scope is None:
        return True
    k = str(key)
    if "|" not in k:
        h = key_host(k)
    else:
        h = issue_host(k)
    return bool(h) and a.allows_host(h)


def allow_row(host, cluster=None):
    """Whether the machine (and its cluster, when known) is visible to this request. True outside a restricted request."""
    a = current()
    return True if a is None or a.scope is None else a.allows_host(host, cluster)


def current():
    """Access of the request being served (None outside a request, in background threads: no filtering there)."""
    try:
        from flask import g, has_request_context
        if has_request_context():
            return getattr(g, "access", None)
    except Exception:                                    # noqa: BLE001
        pass
    return None
