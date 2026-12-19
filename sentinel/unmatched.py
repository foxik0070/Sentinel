"""
466: AI reads uncaught logs.

Detectors report only what someone has a pattern for. A line that looks like
an error but that no plugin processed falls through — and nobody learns about it,
because a missing alert is invisible.

We collect a SAMPLE of such lines and let the model propose a pattern. A proposal
is never activated on its own: a bad pattern either floods the system with noise
or silently shadows a detector that used to work.

PERFORMANCE: this runs in the watcher path over every log line, so it sticks to
cheap operations — one keyword test and a write into bounded memory.
No regexes, no DB, no AI calls.
"""
import logging
import threading

logger = logging.getLogger(__name__)

# Words that make a line look like a problem. Cheap substring test;
# a regex would cost noticeably more on this path.
_SIGNALS = ('error', 'fail', 'critical', 'fatal', 'denied', 'refused',
            'timeout', 'panic', 'exception', 'unable to', 'cannot ',
            'chyba', 'selhal', 'odmít')

# How many samples we keep. A cap, not a queue — once full, collecting stops
# so that a flooded log does not eat memory.
MAX_SAMPLES = 500

# Truncate longer lines so a stack trace does not take the whole cap.
MAX_LINE_LEN = 400

_samples: dict = {}
_lock = threading.Lock()
_stats = {"seen": 0, "captured": 0, "dropped_full": 0}


def looks_interesting(line: str) -> bool:
    """Does the line look like a problem?"""
    low = str(line or '').lower()
    return any(s in low for s in _SIGNALS)


def record(file_path: str, lines) -> int:
    """Remembers a sample of uncaught lines. Returns the number of new ones.

    Grouped by message fingerprint, so a thousand identical errors take
    one slot and the overview shows how often it happens.
    """
    from .alert_quality import normalize_message
    added = 0
    for line in lines or []:
        text = str(line or '').strip()
        if not text:
            continue
        _stats["seen"] += 1
        if not looks_interesting(text):
            continue
        key = (file_path or '?', normalize_message(text))
        with _lock:
            if key in _samples:
                _samples[key]["count"] += 1
                continue
            if len(_samples) >= MAX_SAMPLES:
                _stats["dropped_full"] += 1
                continue
            _samples[key] = {"file": file_path or '?', "sample": text[:MAX_LINE_LEN],
                             "pattern": key[1], "count": 1}
            _stats["captured"] += 1
            added += 1
    return added


def top(limit: int = 20) -> list:
    """Most frequent uncaught messages."""
    with _lock:
        items = sorted(_samples.values(), key=lambda x: -x["count"])
    return items[:max(1, int(limit))]


def stats() -> dict:
    with _lock:
        return dict(_stats, groups=len(_samples))


def clear():
    with _lock:
        _samples.clear()
        for k in _stats:
            _stats[k] = 0


def suggest_prompt(items) -> str:
    """Prompt for proposing patterns from uncaught lines."""
    from .ai_guard import untrusted
    block = "\n".join(f"[{i['file']}] (×{i['count']}) {i['sample'][:200]}"
                      for i in (items or [])[:15])
    return (
        "Jsi expert na monitoring logů. Následující řádky vypadají jako problém, "
        "ale žádný detektor je nezachytil.\n\n"
        f"ŘÁDKY:\n{untrusted(block, 'nezachycené řádky logů')}\n\n"
        "Navrhni nejvýše 3 regexy, které by tyhle případy detekovaly. Regex musí "
        "být konkrétní — příliš obecný by hlásil i běžný provoz.\n"
        'Odpověz POUZE JSON pole: [{"name":"...", "pattern":"...", '
        '"reason":"...", "example":"..."}]'
    )


def validate_suggestions(suggestions, samples=None) -> list:
    """Verifies that proposed regexes are valid and not dangerously broad.

    A pattern like `.*` or `error` matches almost every line and floods the system
    — there is no point offering it.
    """
    import re
    out = []
    for s in suggestions or []:
        if not isinstance(s, dict):
            continue
        pat = str(s.get('pattern') or '').strip()
        if not pat:
            continue
        try:
            rx = re.compile(pat)
        except re.error as e:
            logger.debug(f"466: invalid regex {pat!r}: {e}")
            continue
        # Breadth test BEFORE length: `.*` is short and dangerous at the same time
        # and it is more useful to return it flagged than to drop it silently — the admin
        # would otherwise not know the model proposed something that would flood the system.
        if _too_broad(rx, pat):
            out.append(dict(s, pattern=pat,
                            rejected="příliš obecný — chytal by běžný provoz"))
            continue
        if len(pat) < 4:
                continue                    # too short for a meaningful detector
        matched = sum(1 for it in (samples or []) if rx.search(it.get('sample', '')))
        out.append(dict(s, pattern=pat, matches_samples=matched, rejected=None))
    return out


def _too_broad(rx, pattern: str) -> bool:
    """Does the pattern also match text unrelated to any problem?"""
    if pattern.strip('^$') in ('.*', '.+', '.', '\\w+', '\\S+'):
        return True
    benign = [
        "Started Session 12345 of user root.",
        "Accepted publickey for sentinel from 192.168.2.1 port 22 ssh2",
        "GET /api/status HTTP/1.1 200 512",
        "systemd[1]: Reached target Multi-User System.",
    ]
    return sum(1 for b in benign if rx.search(b)) >= 2
