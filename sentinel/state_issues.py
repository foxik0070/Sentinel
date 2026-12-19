"""State of issues (findings) in SQLite. The code lives in the state_issues_* topic modules; this module only
re-exports every name so that `state_issues.<name>` and the `state` facade work as before."""
# ruff: noqa: F401
import threading
import sqlite3
import json
import os
import time
from datetime import datetime, timezone, timedelta
from . import config
from . import utils
from .state_base import logger, db_lock, _get_conn, shutdown_event
from .state_issues_telemetry import (
    _telemetry_buffer,
    _telemetry_buffer_lock,
    _TELEMETRY_FLUSH_INTERVAL,
    _telemetry_flush_loop,
    _flush_telemetry_buffer,
    _ANOMALY_MIN_SAMPLES,
    _ANOMALY_SIGMA,
    _in_normal_range,
    _anomaly_cooldown,
    save_telemetry_snapshot,
    _write_influxdb,
    get_telemetry_context,
    get_metric_history,
    prune_telemetry,
    prune_issue_history,
    aggregate_telemetry,
    save_telemetry,
    run_db_vacuum,
    save_health_snapshot,
    get_health_history,
    prune_health_snapshots,
    get_metric_series,
)
from .state_issues_actions import (
    prune_expired_actions,
    create_pending_action,
    get_pending_actions,
    get_action,
    list_actions,
    log_action_event,
    get_action_audit,
    mark_action_reviewed,
    set_dry_run_output,
    update_action_status,
    has_pending_action_for_key,
    has_recent_action_for_key,
    log_ssh_execute,
    get_ssh_execute_log,
    get_ssh_history,
    has_auto_remediation_attempted,
    log_auto_remediation,
)
from .state_issues_lifecycle import (
    HUMAN_ONLY_SUFFIXES,
    is_human_only,
    resolve_stale_problems,
    reconcile_detector_issues,
    resolve_aged_event_issues,
    _SECURITY_LOG_LOCK,
    _SECURITY_REPEAT_LAST,
    _SECURITY_REPEAT_INTERVAL,
    _repeat_throttled,
    _security_log_path,
    log_security_event,
    issue_severity,
    resolved_security_long_enough,
    resolve_cleared_noncritical,
    mark_security_cleared,
    _archive_problem,
    mark_resolved,
    resolve_problem,
    _rag_learn_resolved,
    delete_problem,
    _AUTHORITATIVE_FIELDS,
    _merge_problem_row,
    get_problem,
    get_snoozed_count,
    snooze_problem,
    unsnooze_problem,
    assign_issue,
    merge_issues,
    acknowledge_issue,
    unacknowledge_issue,
    _VALID_SEVERITIES,
    set_issue_severity,
)
from .state_issues_ignore import (
    _ignored_cache,
    _ignored_lock,
    _ignored_set,
    _invalidate_ignored,
    is_ignored,
    _ignored_hit_ts,
    _record_ignored_hit,
    _agent_alive_cache,
    _agent_alive,
    _agent_duplicate,
    resolve_agent_duplicates,
    list_ignored,
    add_ignored,
    remove_ignored,
    migrate_ignored_from_file,
)
from .state_issues_problems import (
    save_problem,
    _try_auto_remediate,
    _get_suppress_rules,
    _is_suppressed,
)
from .state_issues_queries import (
    get_active_issues,
    get_recent_issues,
    get_queue_depth,
    get_queue_items,
    cancel_queue_item,
    _SEV_SCORE,
    get_triage_issues,
    get_host_heatmap,
    get_issue_timeline,
    _HIST_COLS,
    get_issue_history_rows,
    get_resolution_time_stats,
    get_flapping_issues,
    get_alert_fatigue_stats,
)
from .state_issues_comments import (
    get_issue_comments,
    add_issue_comment,
    delete_issue_comment,
    get_issue_comments_bulk,
    get_comment_counts,
    get_comment_templates,
    add_comment_template,
    delete_comment_template,
    get_issue_tags,
    add_issue_tag,
    delete_issue_tag,
    get_all_tags,
    get_tag_counts,
)
from .state_issues_admin import (
    save_config_snapshot,
    get_config_history,
    get_config_snapshot,
    session_register,
    session_exists,
    session_touch,
    session_remove,
    list_sessions,
    revoke_session,
    prune_stale_sessions,
    prune_revoked_sessions,
    get_agent_thresholds,
    set_agent_threshold,
    delete_agent_threshold,
    check_agent_thresholds,
    get_custom_patterns,
    add_custom_pattern,
    delete_custom_pattern,
    toggle_custom_pattern,
    log_sentinel_error,
    get_sentinel_errors,
    prune_sentinel_errors,
    _hashlib,
    _hash_api_key,
    create_api_key,
    list_api_keys,
    delete_api_key,
    verify_api_key,
    totp_get,
    totp_setup,
    totp_enable,
    totp_disable,
    totp_verify,
    get_user_last_login,
    save_ai_sessions,
)


# ── Shared-global patching ─────────────────────────────────────────────────────
# The code that used to live here is split over the topic modules above, and a function reads its globals from the module
# it is defined in. Tests (and tools) patch module globals on `state_issues` (`_get_conn`, `db_lock`, `logger`,
# `is_ignored`, `_telemetry_buffer` ...). Setting an attribute on this module therefore also sets it in every topic module
# that holds the same name, so a patch behaves exactly as when everything was one module.
import sys as _sys
import types as _types
from . import (
    state_issues_telemetry as _t_telemetry, state_issues_actions as _t_actions, state_issues_lifecycle as _t_lifecycle,
    state_issues_ignore as _t_ignore, state_issues_problems as _t_problems, state_issues_queries as _t_queries,
    state_issues_comments as _t_comments, state_issues_admin as _t_admin,
)

_TOPIC_MODULES = (_t_telemetry, _t_actions, _t_lifecycle, _t_ignore, _t_problems, _t_queries, _t_comments, _t_admin)


class _StateIssuesModule(_types.ModuleType):
    def __setattr__(self, name, value):
        for mod in _TOPIC_MODULES:
            if name in mod.__dict__:
                mod.__dict__[name] = value
        super().__setattr__(name, value)


_sys.modules[__name__].__class__ = _StateIssuesModule
