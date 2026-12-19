"""
450: Correlation with changes — what happened JUST BEFORE the problem appeared.
447: Causal chain — a {cause → effect} structure, not a paragraph of text.

450 is the cheapest diagnostics we have: most problems do not appear on their
own but after an intervention. Yet this used to be looked up by hand.

Correlation in time is NOT proof of cause. The module therefore never claims
"this caused it" — it returns "this happened before" and leaves the conclusion
to a human, or to the AI, which must label it a hypothesis.

447 returns a TREE, not text. A human has to read a model's paragraph in full
to see what follows from what; a tree shows it at a glance and can be drawn.
"""
import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

# How far before the problem appeared to look for changes. A longer window mostly
# brings unrelated noise — after hours, closeness in time suggests nothing.
DEFAULT_WINDOW_MIN = 120

MAX_CHAIN_DEPTH = 6


def _parse(value):
    if isinstance(value, datetime):
        dt = value
    elif value:
        try:
            dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        except (TypeError, ValueError):
            return None
    else:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _within(ts, start, end):
    dt = _parse(ts)
    return dt is not None and start <= dt <= end


def collect_changes(state, issue, window_min: int = DEFAULT_WINDOW_MIN) -> list:
    """450: What changed in the window before the problem appeared.

    Each source is isolated — a failure of one must not hide the others.
    """
    born = _parse((issue or {}).get('first_seen') or (issue or {}).get('last_seen'))
    if not born:
        return []
    start = born - timedelta(minutes=max(1, int(window_min)))
    host = (issue or {}).get('host') or ''
    out = []

    # Change of Sentinel's own configuration
    try:
        for row in state.get_config_history(limit=50) or []:
            if _within(row.get('timestamp'), start, born):
                out.append({"kind": "config_change", "at": row.get('timestamp'),
                            "what": "Změna konfigurace Sentinelu",
                            "detail": f"hash {str(row.get('content_hash'))[:12]}"})
    except Exception as e:
        logger.debug(f"correlate: config_history unavailable: {e}")

    # Commands executed on hosts
    try:
        for a in state.list_actions(limit=200) or []:
            if not _within(a.get('executed_at') or a.get('created_at'), start, born):
                continue
            if host and a.get('node') and a['node'] != host:
                continue
            out.append({"kind": "action", "at": a.get('executed_at') or a.get('created_at'),
                        "what": f"Vykonán příkaz na {a.get('node') or '?'}",
                        "detail": (a.get('command') or '')[:160]})
    except Exception as e:
        logger.debug(f"correlate: actions unavailable: {e}")

    # Our own interventions (486)
    try:
        for f in state.get_fix_attempts(limit=200) or []:
            if not _within(f.get('applied_at'), start, born):
                continue
            if host and f.get('host') and f['host'] != host:
                continue
            out.append({"kind": "fix_attempt", "at": f.get('applied_at'),
                        "what": f"Pokus o opravu na {f.get('host') or '?'}",
                        "detail": (f.get('command') or '')[:160]})
    except Exception as e:
        logger.debug(f"correlate: fix attempts unavailable: {e}")

    # Other problems that broke out just before — often the same root,
    # it just showed up earlier somewhere else.
    try:
        for other in state.get_active_issues() or []:
            if other.get('key') == (issue or {}).get('key'):
                continue
            if not _within(other.get('first_seen'), start, born):
                continue
            out.append({"kind": "prior_issue", "at": other.get('first_seen'),
                        "what": f"Jiný problém na {other.get('host') or '?'}",
                        "detail": f"[{other.get('plugin_name')}] "
                                  f"{(other.get('last_line') or '')[:120]}"})
    except Exception as e:
        logger.debug(f"correlate: concurrent issues unavailable: {e}")

    for item in out:
        dt = _parse(item['at'])
        item['minutes_before'] = round((born - dt).total_seconds() / 60.0, 1) if dt else None
    return sorted(out, key=lambda x: x.get('minutes_before') if x.get('minutes_before') is not None else 1e9)


def changes_note(changes, limit: int = 5) -> str:
    """Summary of changes for the prompt. The wording must not imply causation."""
    if not changes:
        return "PŘEDCHOZÍ ZMĚNY: žádné nenalezeny.\n"
    lines = ["PŘEDCHOZÍ ZMĚNY (časová souvislost, ne důkaz příčiny):"]
    for c in changes[:limit]:
        mb = c.get('minutes_before')
        when = f"{mb:.0f} min před" if isinstance(mb, (int, float)) else "?"
        lines.append(f"- {when}: {c['what']} — {c['detail']}")
    return "\n".join(lines) + "\n"


def chain_prompt(issue, changes=None, telemetry_note: str = "") -> str:
    """447: Prompt that forces a TREE instead of a paragraph."""
    from .ai_guard import untrusted
    return (
        "Jsi zkušený SRE. Sestav řetěz příčin a následků pro tento problém.\n\n"
        f"PROBLÉM: [{(issue or {}).get('plugin_name', '?')}] "
        f"{(issue or {}).get('host', '?')}:\n"
        f"{untrusted(((issue or {}).get('last_line') or '')[:250])}\n"
        f"{telemetry_note}"
        f"{changes_note(changes)}\n"
        "Vrať řetěz od kořenové příčiny k pozorovanému projevu. Každý článek "
        "je jedna krátká věta. Pokud si nejsi jistý, uveď nižší confidence.\n"
        'Odpověz POUZE JSON: {"root_cause": "<kořenová příčina>", '
        '"chain": ["<následek 1>", "<následek 2>"], '
        '"observed": "<co uživatel vidí>", "confidence": <0-100>}'
    )


def normalize_chain(data) -> dict | None:
    """447: Validate and clean up the structure from the model.

    The model likes to return the chain as one glued string or nested objects;
    the UI needs a flat list of steps. Whatever cannot be normalised is dropped —
    a broken tree is worse than none.
    """
    if not isinstance(data, dict):
        return None
    root = str(data.get('root_cause') or '').strip()
    observed = str(data.get('observed') or '').strip()
    if not root:
        return None

    raw = data.get('chain')
    steps = []
    if isinstance(raw, str):
        # "a -> b -> c", "a → b" and "a; b; c". Normalise the arrow BEFORE the test,
        # otherwise the unicode variant is not split (the condition would run on
        # the original text, where "->" is absent).
        text = raw.replace('→', '->')
        parts = text.split('->') if '->' in text else text.split(';')
        steps = [p.strip() for p in parts if p.strip()]
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                steps.append(item.strip())
            elif isinstance(item, dict):
                val = item.get('effect') or item.get('step') or item.get('text')
                if val and str(val).strip():
                    steps.append(str(val).strip())

    try:
        conf = max(0, min(100, int(data.get('confidence'))))
    except (TypeError, ValueError):
        conf = None

    return {
        "root_cause": root[:300],
        "chain": [s[:300] for s in steps[:MAX_CHAIN_DEPTH]],
        "observed": observed[:300],
        "confidence": conf,
        # The whole chain including both ends — the UI draws it as a tree.
        "nodes": [root[:300]] + [s[:300] for s in steps[:MAX_CHAIN_DEPTH]] +
                 ([observed[:300]] if observed else []),
    }
