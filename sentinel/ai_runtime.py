"""
517: Refusal without data — "I don't know, X is missing" instead of a plausible fabrication.
518: Consistency across queries — the same question must not yield contradictory answers.
519: Answer language per user — prompts today mix Czech and English.
521: Few-shot from real incidents — examples from the same domain.
522: Routing by complexity — trivial task to a small model, correlation to a large one.
523: Token budget per task — 435 collects data, a cap was missing.
525: Answer cache — do not re-analyse the same alert within X minutes.

What they have in common: they are not about WHAT we ask the model, but HOW. Together
they save NPU time and above all make answers more predictable — a model that
answers the same question differently every time cannot be used for decisions.
"""
import hashlib
import logging
import threading
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

# --- 517 -------------------------------------------------------------------

# Phrases with which the model admits it has no basis for an answer. They tell
# us the answer is NOT a claim — and must not be treated as a fact.
_REFUSAL_MARKERS = (
    'nevím', 'nevim', 'nemám dost', 'nemam dost', 'chybí mi', 'chybi mi',
    'nelze určit', 'nelze urcit', 'nedostatek dat', 'není jasné',
    "i don't know", 'insufficient data', 'cannot determine', 'not enough',
)


def refusal_instruction() -> str:
    """517: A prompt sentence that allows the model to say "I don't know".

    Without it the model always writes something — and a plausible-sounding fabrication
    is worse than an admitted gap, because someone starts acting on it.
    """
    return ("Pokud na odpověď nemáš dost podkladů, NEHÁDEJ. Napiš 'NEVÍM' "
            "a uveď, jaký konkrétní údaj ti chybí.")


def is_refusal(text: str) -> bool:
    """Did the model admit it does not know?"""
    low = str(text or '').lower()
    return any(m in low for m in _REFUSAL_MARKERS)


def missing_data_note(available: dict) -> str:
    """517: Tells the model what is NOT available.

    Without it the model silently assumes the missing data is fine —
    "no errors in the log" and "I did not get the log" then blur together.
    """
    missing = [k for k, v in (available or {}).items() if not v]
    if not missing:
        return ""
    return ("NEDOSTUPNÉ ÚDAJE (nepředpokládej, že jsou v pořádku — prostě "
            "je nemáme): " + ", ".join(missing) + "\n")


# --- 519 -------------------------------------------------------------------

def language_instruction(lang: str = 'cs') -> str:
    """519: A uniform answer language.

    Prompts in the project are written in Czech or English depending on when they
    were created, and the model then mixes languages in a single answer.
    """
    return ("Odpověz česky." if str(lang or 'cs').lower().startswith('cs')
            else "Answer in English.")


def request_lang(default=None):
    """Language of the UI that sent the current request: ?lang=, a JSON body field
    `lang`, then the sentinel_lang cookie the UI keeps. Outside a request returns
    `default` (background jobs keep the language their prompt states)."""
    try:
        from flask import has_request_context, request
    except ImportError:  # pragma: no cover
        return default
    if not has_request_context():
        return default
    v = request.args.get('lang')
    if not v and request.is_json:
        body = request.get_json(silent=True)
        v = body.get('lang') if isinstance(body, dict) else None
    v = v or request.cookies.get('sentinel_lang') or 'cs'
    return 'en' if str(v).lower().startswith('en') else 'cs'


def with_language(prompt=None, messages=None, lang=None):
    """Adds the answer-language instruction to a prompt or a message list."""
    instr = language_instruction(lang)
    if messages is not None:
        messages = [dict(m) for m in messages]
        if messages and messages[0].get("role") == "system":
            messages[0]["content"] = f"{messages[0].get('content', '')} {instr}".strip()
        else:
            messages.insert(0, {"role": "system", "content": instr})
        return prompt, messages
    return (f"{prompt}\n\n{instr}" if prompt else prompt), messages


# --- 521 -------------------------------------------------------------------

MAX_FEWSHOT = 3


def build_fewshot(resolved_incidents, plugin: str = '', max_examples: int = MAX_FEWSHOT) -> str:
    """521: Examples of resolved incidents from the same domain.

    A small model learns format and content better from one concrete example
    than from a paragraph of instructions. Only incidents with a VERIFIED solution
    are used — an example with a wrong answer would teach the model the same mistake.
    """
    picked = []
    for inc in resolved_incidents or []:
        if not isinstance(inc, dict):
            continue
        problem = str(inc.get('problem') or inc.get('last_line') or '').strip()
        solution = str(inc.get('solution') or inc.get('command') or '').strip()
        if not problem or not solution:
            continue
        if plugin and inc.get('plugin_name') and inc['plugin_name'] != plugin:
            continue
        picked.append((problem[:150], solution[:150]))
        if len(picked) >= max_examples:
            break
    if not picked:
        return ""
    lines = ["PŘÍKLADY Z TÉHLE INFRASTRUKTURY (skutečné, ověřené):"]
    for p, s in picked:
        lines.append(f"- Problém: {p}\n  Řešení: {s}")
    return "\n".join(lines) + "\n"


# --- 522 -------------------------------------------------------------------

# Tasks where speed pays off over depth. Severity classification
# on a large model is a waste — the answer is a single word anyway.
_SIMPLE_TASKS = {'classify', 'severity', 'category', 'yes_no', 'extract'}
_COMPLEX_TASKS = {'correlate', 'analyze', 'postmortem', 'causal_chain', 'diagnose'}


def route(task: str, prompt_len: int = 0) -> str:
    """522: Which model for this task — 'fast' or 'strong'.

    The nature of the task decides, not the length; a long input for classification
    still means a short answer. The exception is a really large input, where a small
    model cannot hold the context.
    """
    t = str(task or '').strip().lower()
    if t in _COMPLEX_TASKS:
        return 'strong'
    if t in _SIMPLE_TASKS:
        return 'strong' if prompt_len > 6000 else 'fast'
    return 'strong'


# --- 523 -------------------------------------------------------------------

# Token cap per task per hour. Without it a single runaway loop can
# exhaust the whole budget and stop the important things too.
DEFAULT_TOKEN_BUDGET = {
    'classify': 20000, 'extract': 40000, 'summarize': 60000,
    'correlate': 80000, 'analyze': 120000,
}

_token_usage: dict = {}
_token_lock = threading.Lock()


def record_tokens(task: str, tokens: int, now=None) -> None:
    now = now or datetime.now(timezone.utc)
    with _token_lock:
        _token_usage.setdefault(str(task or 'other'), []).append((now, int(tokens or 0)))


def token_budget_left(task: str, now=None, budget: int = None) -> tuple:
    """523: How many tokens are still left for this task (sliding hour)."""
    now = now or datetime.now(timezone.utc)
    t = str(task or 'other')
    cap = budget if budget is not None else DEFAULT_TOKEN_BUDGET.get(t, 60000)
    cutoff = now - timedelta(hours=1)
    with _token_lock:
        used_list = [(ts, n) for ts, n in _token_usage.get(t, []) if ts > cutoff]
        _token_usage[t] = used_list
        used = sum(n for _, n in used_list)
    return max(0, cap - used), used, cap


def token_budget_ok(task: str, now=None, budget: int = None) -> bool:
    left, _, _ = token_budget_left(task, now, budget)
    return left > 0


def reset_token_budget():
    with _token_lock:
        _token_usage.clear()


# --- 525 + 518 -------------------------------------------------------------

# How long an answer stays valid. A longer cache would return stale conclusions
# for a changing system.
DEFAULT_CACHE_TTL_MIN = 15
MAX_CACHE_ENTRIES = 200

_cache: dict = {}
_cache_lock = threading.Lock()
_cache_stats = {"hits": 0, "misses": 0, "conflicts": 0}


def cache_key(task: str, prompt: str) -> str:
    """Fingerprint of the task and query. Normalises whitespace so that a minor
    formatting difference does not cause a needless recomputation."""
    norm = ' '.join(str(prompt or '').lower().split())
    return hashlib.sha256(f"{task}|{norm}".encode()).hexdigest()[:32]


def cache_get(task: str, prompt: str, now=None, ttl_min: int = DEFAULT_CACHE_TTL_MIN):
    """525: Answer from the cache if fresh."""
    now = now or datetime.now(timezone.utc)
    key = cache_key(task, prompt)
    with _cache_lock:
        entry = _cache.get(key)
        if not entry:
            _cache_stats["misses"] += 1
            return None
        if (now - entry['at']).total_seconds() / 60.0 > ttl_min:
            _cache.pop(key, None)
            _cache_stats["misses"] += 1
            return None
        _cache_stats["hits"] += 1
        return entry['answer']


def cache_put(task: str, prompt: str, answer: str, now=None) -> dict | None:
    """525 + 518: Stores the answer and reports when the model contradicts itself.

    A conflict is NOT overwritten silently: when a different answer arrives for the
    same question, it is a sign the model cannot be relied on in this matter — and the
    user should see that.
    """
    now = now or datetime.now(timezone.utc)
    key = cache_key(task, prompt)
    ans = str(answer or '')
    conflict = None
    with _cache_lock:
        prev = _cache.get(key)
        if prev and _materially_different(prev['answer'], ans):
            _cache_stats["conflicts"] += 1
            conflict = {"previous": prev['answer'][:200], "current": ans[:200],
                        "note": "Model na stejnou otázku odpověděl jinak."}
        if len(_cache) >= MAX_CACHE_ENTRIES:
            oldest = min(_cache.items(), key=lambda kv: kv[1]['at'])[0]
            _cache.pop(oldest, None)
        _cache[key] = {"answer": ans, "at": now}
    return conflict


def _materially_different(a: str, b: str) -> bool:
    """Do the answers differ in content, not just wording?

    A minor deviation in word order is not a contradiction; we evaluate word overlap.
    """
    import re as _re
    # Strip punctuation: "full," and "full" are the same word, and without cleaning
    # a different word order would look like a contradiction.
    def words(s):
        return {w for w in _re.findall(r'\w+', str(s or '').lower()) if len(w) > 3}

    wa, wb = words(a), words(b)
    if not wa or not wb:
        return bool(wa) != bool(wb)
    return len(wa & wb) / len(wa | wb) < 0.5


def cache_stats() -> dict:
    with _cache_lock:
        total = _cache_stats["hits"] + _cache_stats["misses"]
        return dict(_cache_stats, entries=len(_cache),
                    hit_rate=round(_cache_stats["hits"] / total * 100, 1) if total else None)


def cache_clear():
    with _cache_lock:
        _cache.clear()
        for k in _cache_stats:
            _cache_stats[k] = 0
