"""
480: Detection of false alarms.

An alert that resolved itself within a minute a hundred times informs nobody —
it only dulls attention, so next time nobody notices the real one either.

The evaluation is DETERMINISTIC, computed from the issue history. AI is not
involved: "how many times did it resolve itself" is a question for SQL, not a model.

NEVER SUGGESTED FOR SILENCING:
  - anything a human ever resolved (resolved_by filled in) — then it was no false alarm
  - anything that led to an intervention (fix_attempts) — someone considered it real
  - anything with few occurrences — too early to conclude

The suggestion is always a DELAY, never disabling: when a problem resolves itself
within a minute, reporting after five is enough and only noise disappears, not signal.
"""
import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# How many occurrences are needed before drawing any conclusion.
MIN_OCCURRENCES = 10

# Up to this duration a problem is considered transient.
TRANSIENT_MAX_MIN = 10

# Below this limit it is most likely a one-off event, not a state —
# delaying the report does not help there (see the note in _suggestion).
ONESHOT_MAX_MIN = 2

# Percentage of occurrences that must resolve themselves to be a candidate.
SELF_RESOLVED_MIN_PCT = 95.0

# Resolved by a human = it was not a false alarm. One such occurrence is enough.
_HUMAN_REASONS = {'recheck_forced', 'manual', 'resolved_manually'}

# Parts of the message that change between occurrences and would prevent grouping.
_NUM_RE = re.compile(r'\d+([.,]\d+)?')
_TIME_RE = re.compile(r'\b\d{1,2}:\d{2}(:\d{2})?\b')
_DATE_RE = re.compile(r'\b\d{4}-\d{2}-\d{2}\b|\b[A-Z][a-z]{2}\s+\d{1,2}\b')
_HEX_RE = re.compile(r'\b[0-9a-f]{8,}\b', re.I)


def normalize_message(line: str) -> str:
    """Blank out the variable parts of a message so occurrences can be grouped.

    Without this every occurrence with a different number would look like a
    unique problem and nothing would ever add up.
    """
    s = str(line or '').strip()
    s = _DATE_RE.sub('<d>', s)
    s = _TIME_RE.sub('<t>', s)
    s = _HEX_RE.sub('<h>', s)
    s = _NUM_RE.sub('<n>', s)
    return ' '.join(s.split())[:200]


def _parse(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _duration_min(row):
    a, b = _parse(row.get('first_seen')), _parse(row.get('resolved_at'))
    if not a or not b:
        return None
    d = (b - a).total_seconds() / 60.0
    return d if d >= 0 else None


def _median(values):
    if not values:
        return None
    v = sorted(values)
    n = len(v)
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def analyze(history_rows, touched_keys=None, min_occurrences: int = MIN_OCCURRENCES) -> list:
    """Find groups of alerts that repeatedly resolve themselves.

    `touched_keys` are keys of issues someone intervened on (486) —
    those are excluded from suggestions whatever the statistics look like.
    """
    touched = set(touched_keys or ())
    groups: dict = {}

    for row in history_rows or []:
        if not isinstance(row, dict):
            continue
        gid = (row.get('plugin_name') or '', row.get('host') or '',
               normalize_message(row.get('last_line')))
        g = groups.setdefault(gid, {
            "count": 0, "self_resolved": 0, "human": 0,
            "durations": [], "keys": set(), "sample": row.get('last_line') or '',
        })
        g["count"] += 1
        g["keys"].add(row.get('key') or '')
        by = (row.get('resolved_by') or '').strip()
        reason = (row.get('resolve_reason') or '').strip().lower()
        if by or reason in _HUMAN_REASONS:
            g["human"] += 1
        else:
            g["self_resolved"] += 1
        d = _duration_min(row)
        if d is not None:
            g["durations"].append(d)

    out = []
    for (plugin, host, pattern), g in groups.items():
        if g["count"] < min_occurrences:
            continue
        if g["human"]:
            continue                       # a human resolved it once → it was not noise
        if g["keys"] & touched:
            continue                       # someone intervened on it
        pct = g["self_resolved"] / g["count"] * 100.0
        if pct < SELF_RESOLVED_MIN_PCT:
            continue
        med = _median(g["durations"])
        if med is None:
            continue
        out.append({
            "plugin_name": plugin,
            "host": host,
            "pattern": pattern,
            "sample": g["sample"][:200],
            "occurrences": g["count"],
            "self_resolved_pct": round(pct, 1),
            "median_duration_min": round(med, 1),
            "transient": med <= TRANSIENT_MAX_MIN,
            "suggestion": _suggestion(med, g["count"]),
        })
    return sorted(out, key=lambda x: -x["occurrences"])


def _suggestion(median_min: float, count: int) -> dict:
    """A concrete, verifiable suggestion — not "consider adjusting the threshold".

    For transient problems we suggest DELAYING the report. Disabling it would
    also drop the case where the problem does not go away — and that is exactly
    the one that matters.
    """
    if median_min <= TRANSIENT_MAX_MIN:
        # With a margin above the median so slightly longer occurrences are not silenced.
        delay = max(5, int(median_min * 3) + 2)
        s = {
            "kind": "delay",
            "delay_min": delay,
            "text": (f"Hlásit až když problém trvá déle než {delay} min. "
                     f"Polovina z {count} výskytů zmizela do "
                     f"{median_min:.0f} min sama."),
        }
        if median_min <= ONESHOT_MAX_MIN:
            # A STATE cannot be told from an EVENT by the data: "service is down"
            # and "someone touched the honeypot" both last a minute. For an event
            # a delay makes no sense — it cannot last longer, so it would be
            # silenced completely. A human has to point that out, not an estimate.
            s["note"] = ("Ověř, jestli nejde o jednorázovou událost (např. "
                         "záznam z honeypotu nebo přihlášení). U těch zdržení "
                         "nepomůže — patří spíš mezi informace než mezi issue.")
        return s
    return {
        "kind": "review_threshold",
        "delay_min": None,
        "text": (f"Problém trvá dlouho (medián {median_min:.0f} min), ale vždy "
                 f"skončí sám. Spíš než utišit stojí za to ověřit, jestli je "
                 f"práh detektoru nastavený správně."),
    }


def summarize(candidates) -> dict:
    """How much noise could be removed."""
    cands = candidates or []
    noise = sum(c["occurrences"] for c in cands if c.get("transient"))
    return {
        "candidates": len(cands),
        "transient": sum(1 for c in cands if c.get("transient")),
        "suppressible_alerts": noise,
    }
