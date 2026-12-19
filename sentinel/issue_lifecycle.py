"""Shared recheck rules — "is this issue still valid?"

The logic was extracted from routes/issues.py, where it lived inside a view function
and could therefore only be triggered by manually clicking the stethoscope in the UI.
Because of that, issues the source stopped reporting were closed only when someone
noticed. Now the periodic auto-recheck in the maintenance loop uses the same rules too.

The rules are deterministic (no AI): they decide based on how long the source has
been silent and whether the source is able to report at all.
"""
import logging
from datetime import datetime, timezone

from . import config, state

logger = logging.getLogger(__name__)

# Verdicts
STILL_ACTIVE = 'still_active'
RESOLVED = 'resolved'
UNCERTAIN = 'uncertain'


def issue_age_minutes(prob: dict) -> float:
    """How many minutes have passed since the last detection. Unreadable last_seen → 0.0."""
    try:
        seen = datetime.fromisoformat(prob.get('last_seen'))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - seen).total_seconds() / 60.0
    except (TypeError, ValueError):
        return 0.0


def evaluate(prob: dict, key: str = '') -> tuple[str, str, float]:
    """Assesses whether the issue is still valid.

    Returns (verdict, detail, age_min). Verdict is STILL_ACTIVE / RESOLVED /
    UNCERTAIN — the caller decides what to do (the UI offers force, the maintenance
    loop leaves UNCERTAIN alone).
    """
    key = key or prob.get('key') or ''
    age_min = issue_age_minutes(prob)

    fresh = int(getattr(config, 'RECHECK_FRESH_MIN', 10))
    agent_silence = int(getattr(config, 'RECHECK_AGENT_SILENCE_MIN', 15))
    source_silence = int(getattr(config, 'RECHECK_SOURCE_SILENCE_MIN', 45))

    if age_min < fresh:
        return (STILL_ACTIVE,
                f"Issue byl znovu detekován před {int(age_min)} min — stále platí.",
                age_min)

    if key.startswith('AGENT|'):
        hostname = key.split('|')[1] if '|' in key else ''
        try:
            agent = next((a for a in state.get_all_agents()
                          if a.get('hostname') == hostname), None)
        except Exception as e:
            logger.debug(f"evaluate: failed to load agents: {e}")
            agent = None
        if agent and agent.get('status') == 'ONLINE' and age_min > agent_silence:
            return (RESOLVED,
                    f"Agent {hostname} je online a issue nehlásil {int(age_min)} min "
                    f"— problém pominul.",
                    age_min)
        if agent and agent.get('status') != 'ONLINE':
            return (UNCERTAIN,
                    f"Agent {hostname} je offline — nelze ověřit, ponecháno aktivní.",
                    age_min)
        return (UNCERTAIN,
                "Issue je čerstvý nebo agent neznámý — ponecháno aktivní.",
                age_min)

    if age_min > source_silence:
        # Internal detectors (telemetry, HA, heartbeat, watcher) run on the order of minutes
        return (RESOLVED,
                f"Zdroj issue nere-detekoval {int(age_min)} min — problém pominul.",
                age_min)

    return (UNCERTAIN,
            f"Poslední detekce před {int(age_min)} min — příliš čerstvé "
            f"na automatické vyřešení.",
            age_min)


def auto_recheck_pass(min_age_hours: int | None = None) -> list:
    """Goes through long-open issues and closes those that have passed according to the rules.

    Deliberately handles only the RESOLVED verdict — UNCERTAIN is left to a human. Returns
    a list of (key, detail) of closed issues.
    """
    if not getattr(config, 'AUTO_RECHECK_ENABLED', True):
        return []
    # None = take from config; an explicit 0 means "no minimum age"
    min_age = int(min_age_hours if min_age_hours is not None
                  else getattr(config, 'AUTO_RECHECK_MIN_AGE_HOURS', 6))
    min_age_min = max(0, min_age) * 60.0

    closed = []
    try:
        issues = state.get_active_issues(include_snoozed=False)
    except Exception as e:
        logger.error(f"auto_recheck_pass: cannot load issues: {e}")
        return []

    for prob in issues:
        key = prob.get('key') or ''
        if not key:
            continue
        # Acknowledged ones are left alone — someone knows about them and is handling them.
        if (prob.get('status') or '') == 'acknowledged':
            continue
        # Findings that only a person may close (state_issues.HUMAN_ONLY_SUFFIXES) are never judged by the clock.
        from . import state_issues
        if state_issues.is_human_only(key, prob.get('severity')):
            continue
        try:
            verdict, detail, age_min = evaluate(prob, key)
        except Exception as e:
            logger.debug(f"auto_recheck_pass: {key}: {e}")
            continue
        if verdict != RESOLVED or age_min < min_age_min:
            continue
        try:
            state.mark_resolved(key, reason='recheck_auto', resolved_by='system')
            closed.append((key, detail))
        except Exception as e:
            logger.error(f"auto_recheck_pass: mark_resolved({key}) selhalo: {e}")

    if closed:
        logger.info(f"auto_recheck_pass: closed {len(closed)} issues")
    return closed
