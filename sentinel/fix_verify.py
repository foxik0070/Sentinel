"""
486: Verification that a fix worked.

Previously an intervention ended when the command ran without error — but that
does not mean the problem went away. This module remembers the fix attempt and,
after a delay, checks whether the issue came back.

The verdict is DELIBERATELY deterministic (comparison of timestamps), not AI. AI is
asked only for interpretation, if the caller requests it — for the question "did the
problem come back?" a timestamp is more reliable than a model.

The result feeds into feedback (527): a fix that demonstrably did not work is
recorded as rejected, so autofix flags it next time. This way the system learns
from real outcomes, not just from user clicks.

Verdict detail texts are stored and shown to users; they stay Czech here (UI text).
"""
import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

# How long after the intervention we wait before evaluating. A shorter window
# would mark as successful fixes that only silenced the symptom for a while.
DEFAULT_WAIT_MIN = 15

# Upper bound — beyond it the comparison means little, because anything
# else could have happened in the meantime.
MAX_WAIT_MIN = 240

VERDICT_WORKED = 'worked'
VERDICT_FAILED = 'failed'
VERDICT_UNCERTAIN = 'uncertain'
VERDICT_PENDING = 'pending'


def _parse_iso(value):
    """Lenient parsing of a time from the DB. Returns an aware datetime in UTC, or None.

    Times in the DB were historically written in two ways (naive from SQLite
    `datetime('now')` and ISO with an offset) — naive is treated as UTC, otherwise
    the difference would be off by hours.
    """
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        except (TypeError, ValueError):
            return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def is_due(attempt, now=None) -> bool:
    """Is the attempt due for evaluation?"""
    if (attempt or {}).get('status') != VERDICT_PENDING:
        return False
    due = _parse_iso(attempt.get('verify_after'))
    if not due:
        return False
    return (now or datetime.now(timezone.utc)) >= due


def evaluate(attempt, problem, now=None) -> tuple:
    """Evaluates one fix attempt. Returns (verdict, explanation).

    `problem` is the current state of the issue from the DB (None = the issue no longer exists).
    """
    now = now or datetime.now(timezone.utc)
    applied = _parse_iso((attempt or {}).get('applied_at'))
    if not applied:
        return VERDICT_UNCERTAIN, "Neznámý čas zásahu — nelze porovnat."

    waited_min = (now - applied).total_seconds() / 60.0
    if waited_min > MAX_WAIT_MIN:
        return (VERDICT_UNCERTAIN,
                f"Od zásahu uplynulo {int(waited_min)} min — na závěr příliš dlouho.")

    # The issue disappeared completely (resolved, deleted) → the fix worked.
    if not problem:
        return VERDICT_WORKED, f"Issue po zásahu zmizel (po {int(waited_min)} min)."

    if problem.get('resolved') or problem.get('status') == 'resolved':
        return VERDICT_WORKED, f"Issue byl vyřešen {int(waited_min)} min po zásahu."

    last_seen = _parse_iso(problem.get('last_seen'))
    if not last_seen:
        return VERDICT_UNCERTAIN, "Issue nemá čas poslední detekce — nelze porovnat."

    # Core of the decision: was the problem detected AGAIN only AFTER the intervention?
    if last_seen > applied:
        mins = (now - last_seen).total_seconds() / 60.0
        return (VERDICT_FAILED,
                f"Problém byl znovu detekován {int((last_seen - applied).total_seconds() / 60)} min "
                f"po zásahu (naposledy před {int(mins)} min) — oprava nezabrala.")

    return (VERDICT_WORKED,
            f"Od zásahu ({int(waited_min)} min) se problém znovu neobjevil.")


def summarize(attempts) -> dict:
    """Fix success statistics — how many interventions actually worked."""
    counts = {}
    for a in attempts or []:
        counts[a.get('status') or VERDICT_PENDING] = counts.get(a.get('status') or VERDICT_PENDING, 0) + 1
    worked = counts.get(VERDICT_WORKED, 0)
    failed = counts.get(VERDICT_FAILED, 0)
    return {
        "counts": counts,
        "total": sum(counts.values()),
        "success_pct": round(worked / (worked + failed) * 100, 1) if (worked + failed) else None,
    }


def run_due_verifications(state, notify=None, now=None) -> dict:
    """Evaluates all due attempts. Returns a summary for the log.

    `state` and `notify` are passed in from outside so the module can be tested
    without a DB and without sending notifications.
    """
    now = now or datetime.now(timezone.utc)
    done = {VERDICT_WORKED: 0, VERDICT_FAILED: 0, VERDICT_UNCERTAIN: 0}

    for attempt in state.get_pending_fix_attempts():
        if not is_due(attempt, now):
            continue
        try:
            problem = state.get_problem(attempt.get('problem_key'))
        except Exception as e:
            logger.error(f"fix_verify: get_problem failed: {e}")
            continue

        verdict, detail = evaluate(attempt, problem, now)
        if verdict == VERDICT_PENDING:
            continue
        state.close_fix_attempt(attempt['id'], verdict, detail)
        done[verdict] = done.get(verdict, 0) + 1

        # Link 486 → 527: what demonstrably did not work should not be offered
        # as a ready solution next time. Uncertain is not recorded — for an
        # uncertain result it would only clutter memory with false rejections.
        if verdict in (VERDICT_WORKED, VERDICT_FAILED) and attempt.get('command'):
            try:
                state.record_ai_feedback(
                    kind='autofix',
                    rating='applied' if verdict == VERDICT_WORKED else 'down',
                    suggestion=attempt['command'],
                    problem_key=attempt.get('problem_key') or '',
                    plugin_name=attempt.get('plugin_name') or '',
                    host=attempt.get('host') or '',
                    reason='' if verdict == VERDICT_WORKED else f"Ověřeno automaticky: {detail}",
                    username='auto-verify')
            except Exception as e:
                logger.error(f"fix_verify: writing feedback failed: {e}")

        if verdict == VERDICT_FAILED and notify:
            try:
                notify(attempt, detail)
            except Exception as e:
                logger.error(f"fix_verify: notification failed: {e}")

    return done


def wait_until(minutes=None, now=None) -> str:
    """Time at which the attempt should be evaluated (ISO, UTC)."""
    try:
        m = int(minutes) if minutes is not None else DEFAULT_WAIT_MIN
    except (TypeError, ValueError):
        m = DEFAULT_WAIT_MIN
    m = max(1, min(m, MAX_WAIT_MIN))
    return ((now or datetime.now(timezone.utc)) + timedelta(minutes=m)).isoformat()
