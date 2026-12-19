"""Leaf module shared by chat_service.py and the ChatService mixins (chat_*.py).

Holds module-level state and helpers that both sides use, so that the mixin modules
never have to import chat_service at import time. chat_service re-exports every name.
"""
import json
import logging
import os
import threading
from datetime import datetime

from . import config
from . import state

logger = logging.getLogger("sentinel.chat")

class AIResult(str):
    """507: Result of an AI call — a str with a success flag.

    execute_ollama() historically returned errors as ordinary text ("Chyba spojení
    s AI: …"), so every caller had to guess from the prefix whether it got an
    answer or an error. When the wording changed, the error message got stored as
    content (digest, postmortem, runbook).

    It subclasses str, so all ~19 callers work unchanged (.strip(),
    formatting, concatenation), but new code only needs `if not result.ok:`.
    """
    ok: bool = True
    error: str = ""

    def __new__(cls, text: str, ok: bool = True, error: str = ""):
        obj = super().__new__(cls, text if text is not None else "")
        obj.ok = ok
        obj.error = error
        return obj

    @classmethod
    def failure(cls, message: str) -> "AIResult":
        return cls(message, ok=False, error=message)


global_active_clients = {}
global_active_clients_lock = threading.Lock()

IGNORED_FILE = os.path.join(config.LOG_DIR, "ignored_issues.json")

def _last_digest_date():
    """Date of the last AI daily digest from kv_settings, or None.

    The maintenance loop keeps "did I already send it today?" in a local variable
    that is lost on restart. Without this read, a restart in the digest hour would
    send the overview again. The digest stores the date itself as 'YYYY-MM-DD HH:MM'.
    """
    try:
        raw = json.loads(state.get_setting('ai_daily_digest') or '{}').get('date', '')
        return datetime.strptime(raw[:10], '%Y-%m-%d').date() if raw else None
    except Exception as e:
        logger.debug(f"_last_digest_date: {e}")
        return None
