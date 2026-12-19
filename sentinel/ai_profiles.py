"""
508: Context window per task.

Until now `num_ctx` was chosen by eye and the code had five different values
scattered around with no obvious rule. A large window for a simple task costs
time — on both NPU and CPU latency grows with context size without helping the
answer.

Profiles are named after WHAT IS BEING DONE, not after size: callers do not
have to guess numbers, and when the model changes it is tuned in one place.
"""
import logging

logger = logging.getLogger(__name__)

# num_ctx  … how much context the model gets
# max_tokens … how long the answer may be
# temperature … as low as possible for machine-processed answers
PROFILES: dict[str, dict] = {
    # Category, severity, yes/no. Both input and output are short;
    # a large window would only slow things down.
    "classify": {"num_ctx": 512, "max_tokens": 80, "temperature": 0.0},

    # Structured output from a short prompt (autofix, step selection).
    # The answer must be complete, otherwise the JSON gets cut off — see 462.
    "extract": {"num_ctx": 1024, "max_tokens": 400, "temperature": 0.1},

    # Text for a human — summary, escalation, explanation.
    "summarize": {"num_ctx": 2048, "max_tokens": 400, "temperature": 0.2},

    # Relations between several sources: telemetry, neighbouring issues, changes.
    "correlate": {"num_ctx": 4096, "max_tokens": 600, "temperature": 0.1},

    # Analysis of longer input (logs, diagnostics output).
    "analyze": {"num_ctx": 8192, "max_tokens": 800, "temperature": 0.1},
}

DEFAULT_PROFILE = "summarize"


def for_task(task: str, **overrides) -> dict:
    """Parameters for the given task. An unknown name falls back to the default profile —
    a worse answer is still better than an exception on the way to the AI."""
    prof = PROFILES.get(str(task or '').strip().lower())
    if prof is None:
        logger.debug(f"ai_profiles: unknown profile {task!r}, using {DEFAULT_PROFILE}")
        prof = PROFILES[DEFAULT_PROFILE]
    out = dict(prof)
    out.update({k: v for k, v in overrides.items() if v is not None})
    return out


def fits(task: str, prompt: str, chars_per_token: int = 4) -> bool:
    """Does the prompt fit into the profile's window?

    Rough estimate (chars/4) — exact token counting would require the model's
    tokenizer. Meant for warnings, not for hard decisions.
    """
    prof = for_task(task)
    return len(str(prompt or '')) / max(1, chars_per_token) <= prof['num_ctx']


def pick_for_prompt(prompt: str, preferred: str = None) -> str:
    """The profile the prompt still fits into.

    If it does not fit into the preferred one, move to a larger one — truncated
    context gives a worse answer than a slower run.
    """
    order = ["classify", "extract", "summarize", "correlate", "analyze"]
    start = order.index(preferred) if preferred in order else 0
    for name in order[start:]:
        if fits(name, prompt):
            return name
    return "analyze"
