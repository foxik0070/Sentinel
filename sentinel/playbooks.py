"""
493: Learning from manual interventions.

When an admin fixes a problem by hand over SSH, that knowledge is lost today —
next time the same problem is solved from scratch and the AI suggests something else.

We derive a procedure from what really happened: a manual command after which
the problem disappeared. The key is the problem SIGNATURE (plugin + message
fingerprint), so the procedure is found for the next occurrence with different numbers too.

RULES TO KEEP:

1. Correlation in time is not proof. "The problem disappeared after the command"
   does not mean the command fixed it — it may have gone away by itself. Hence
   SEVERAL independent confirmations are required and the result is a suggestion,
   not a rule.

2. A procedure never runs by itself. It is an offer for a human; the only path
   to automation goes through the allowlist and 505.

3. Failed commands are not collected. What failed is not a procedure.
"""
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# How soon after the command the problem must disappear for it to count.
# A longer window would link unrelated things.
RESOLVE_WINDOW_MIN = 30

# How many independent confirmations we want before offering a procedure.
MIN_EVIDENCE = 2

# Accounts that are not humans — their interventions are handled by 486/505.
_NON_HUMAN = {'ai_auto', 'system', 'auto-verify', 'action', ''}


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


def signature(plugin: str, message: str) -> str:
    """Problem signature — plugin + message fingerprint without the variable parts."""
    from .alert_quality import normalize_message
    return f"{(plugin or '?').strip()}|{normalize_message(message)}"


def _human_commands(ssh_log, actions):
    """Manual, successful commands from both sources, unified into one shape."""
    out = []
    for row in ssh_log or []:
        if not isinstance(row, dict) or not row.get('success'):
            continue
        actor = str(row.get('actor') or '').strip().lower()
        if actor in _NON_HUMAN:
            continue
        out.append({"host": row.get('hostname') or '', "command": row.get('command') or '',
                    "at": row.get('executed_at'), "actor": row.get('actor') or '',
                    "source": "ssh_console"})
    for a in actions or []:
        if not isinstance(a, dict) or a.get('status') != 'executed':
            continue
        actor = str(a.get('executed_by') or '').strip().lower()
        if actor in _NON_HUMAN:
            continue
        out.append({"host": a.get('node') or '', "command": a.get('command') or '',
                    "at": a.get('executed_at') or a.get('created_at'),
                    "actor": a.get('executed_by') or '', "source": "action",
                    "problem_key": a.get('problem_key') or ''})
    return [c for c in out if c['command'] and _parse(c['at'])]


def derive(resolved_issues, ssh_log=None, actions=None,
           min_evidence: int = MIN_EVIDENCE, window_min: int = RESOLVE_WINDOW_MIN) -> list:
    """493: Derives procedures from manual interventions after which the problem disappeared.

    `resolved_issues` = records from issue_history (they have resolved_at).
    """
    cmds = _human_commands(ssh_log, actions)
    if not cmds:
        return []

    book: dict = {}
    for iss in resolved_issues or []:
        if not isinstance(iss, dict):
            continue
        resolved = _parse(iss.get('resolved_at'))
        if not resolved:
            continue
        host = iss.get('host') or ''
        sig = signature(iss.get('plugin_name'), iss.get('last_line'))

        for c in cmds:
            at = _parse(c['at'])
            # The command must PRECEDE the resolution and be close to it.
            if not at or at > resolved:
                continue
            if (resolved - at).total_seconds() / 60.0 > window_min:
                continue
            # Either it was linked directly to this problem, or at least to the same machine.
            same_key = c.get('problem_key') and c['problem_key'] == iss.get('key')
            if not same_key and (not host or c['host'] != host):
                continue
            entry = book.setdefault((sig, c['command']), {
                "signature": sig, "command": c['command'],
                "plugin_name": iss.get('plugin_name') or '', "hosts": set(),
                "actors": set(), "issues": set(), "direct_links": 0,
                "sample_message": (iss.get('last_line') or '')[:200],
            })
            # The evidence is the NUMBER OF DISTINCT INCIDENTS, not the number of pairs.
            # If pairs were counted, three incidents and three commands in the window
            # would give nine "proofs" and the confidence would shoot up from nothing.
            entry["issues"].add(iss.get('key') or id(iss))
            entry["hosts"].add(host)
            entry["actors"].add(c['actor'])
            if same_key:
                entry["direct_links"] += 1

    out = []
    for e in book.values():
        e["evidence"] = len(e["issues"])
        if e["evidence"] < min_evidence:
            continue
        out.append({
            "signature": e["signature"],
            "plugin_name": e["plugin_name"],
            "command": e["command"],
            "evidence": e["evidence"],
            "direct_links": e["direct_links"],
            "hosts": sorted(h for h in e["hosts"] if h),
            "actors": sorted(a for a in e["actors"] if a),
            "sample_message": e["sample_message"],
            "confidence": _confidence(e),
            "caveat": ("Odvozeno z časové souvislosti — problém mohl pominout "
                       "i sám. Ověř, než to použiješ."),
        })
    return sorted(out, key=lambda x: (-x["confidence"], -x["evidence"]))


def _confidence(entry) -> int:
    """Rough confidence 0-100. A direct link to the issue weighs more than a machine match."""
    # Gradually, not in a jump — two incidents are a hint, five are a pattern.
    score = min(60, 12 + entry["evidence"] * 10)
    score += min(30, entry["direct_links"] * 15)
    if len(entry["actors"]) > 1:
        score += 10                     # independently confirmed by more people
    return min(100, score)


def find_for_issue(playbooks, issue) -> list:
    """Procedures applicable to a specific problem."""
    sig = signature((issue or {}).get('plugin_name'), (issue or {}).get('last_line'))
    return [p for p in playbooks or [] if p.get('signature') == sig]
