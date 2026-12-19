"""AI plumbing of ChatService: ignored issues, notifications, chat context building, LLM calls, KB."""
import json
import logging
import os
import time
import requests
from . import ai_guard
from . import ai_runtime
from . import config
from . import rag
from . import state
from . import utils
from .auth import can_read_logs as _auth_can_read_logs
from .chat_shared import AIResult
from .chat_shared import IGNORED_FILE

logger = logging.getLogger("sentinel.chat")


class ContextMixin:
    """Methods of ChatService: context group (moved unchanged)."""

    def load_ignored_issues(self):
        """The DB is the source of truth — the ignore must already apply when a problem
        is written, which the JSON file could not achieve. The old file is taken over
        once so the user does not lose what they already ignored."""
        try:
            state.migrate_ignored_from_file(IGNORED_FILE)
            return {row['key'] for row in state.list_ignored()}
        except Exception as e:
            logger.error(f"Loading ignored issues failed: {e}")
            return set()

    def save_ignored_issues(self):
        """Kept for callers; saving is no longer needed, the DB is the source of truth."""
        return

    def apply_ignored_issues(self):
        """Refreshes the local copy from the DB (runs periodically from /api/status)."""
        try:
            self.ignored_issues = {row['key'] for row in state.list_ignored()}
        except Exception as e:
            logger.error(f"Error syncing ignored issues: {e}")

    def _send_notification(self, key: str, channel: str, host: str, msg: str,
                           kind: str = "incident", severity: str = None):
        """Kept for callers — everything goes through notifier.notify (the only path)."""
        try:
            from . import notifier
            notifier.notify(key, channel, host, msg, severity=severity, kind=kind)
        except Exception as e:
            logger.error(f"_send_notification error: {e}")

    def _sync_gitea_issue(self, issue: dict):
        """415: Sync critical issue to Gitea as a new issue."""
        gitea_url = getattr(config, 'GITEA_URL', '').rstrip('/')
        gitea_token = getattr(config, 'GITEA_TOKEN', '')
        gitea_repo = getattr(config, 'GITEA_REPO', '')  # "owner/repo"
        if not gitea_url or not gitea_token or not gitea_repo:
            return
        ch = issue.get("channel_type", "").lower()
        if ch not in ("security", "root"):
            return  # Only sync critical channels
        try:
            title = f"[Sentinel][{ch.upper()}] {issue.get('host', 'unknown')}: {issue.get('plugin_name', '')}"
            body = (
                f"**Host:** {issue.get('host', 'N/A')}\n"
                f"**Channel:** {ch.upper()}\n"
                f"**Message:** {issue.get('last_line', '')[:500]}\n"
                f"**Key:** `{issue.get('key', '')}`\n"
                f"**First seen:** {issue.get('first_seen', '')}\n\n"
                f"*Auto-created by Sentinel*"
            )
            url = f"{gitea_url}/api/v1/repos/{gitea_repo}/issues"
            resp = requests.post(url, json={"title": title, "body": body},
                                 headers={"Authorization": f"token {gitea_token}",
                                          "Content-Type": "application/json"}, timeout=10)
            if resp.status_code in (200, 201):
                logger.info(f"Gitea issue created: {resp.json().get('html_url', '')}")
            else:
                logger.warning(f"Gitea issue create failed: {resp.status_code} {resp.text[:200]}")
        except Exception as e:
            logger.debug(f"gitea_sync: {e}")

    def build_logs_context(self, max_files: int = None, lines_per_file: int = None,
                           max_chars: int = 6000) -> str:
        """Last N lines of the logs that active issues refer to.

        The model got only the issue overview, not the logs themselves — so to "summarise
        the logs" it truthfully answered that it had none. Sending all logs is impossible,
        the context has a cap, so only files that active issues really refer to are taken,
        sorted by how many of them point at each.

        The path comes from the DB, where plugins write, so it must pass
        `_safe_log_path()` — otherwise a modified record could make the model
        read an arbitrary file.
        """
        max_files = max_files or int(getattr(config, 'CHAT_LOGS_MAX_FILES', 5))
        lines_per_file = lines_per_file or int(getattr(config, 'CHAT_LOGS_LINES', 40))
        if max_files <= 0 or lines_per_file <= 0:
            return ""
        try:
            active = state.get_active_issues()
        except Exception as e:
            utils.log_message(f"[!] build_logs_context: {e}")
            return ""

        counts = {}
        for i in active:
            det = i.get('details')
            if isinstance(det, str):
                try:
                    det = json.loads(det)
                except Exception:
                    det = None
            lf = (det or {}).get('log_file') if isinstance(det, dict) else None
            if lf:
                counts[lf] = counts.get(lf, 0) + 1
        if not counts:
            return ""

        out, used = [], 0
        for lf, n in sorted(counts.items(), key=lambda kv: -kv[1])[:max_files]:
            path = self._safe_log_path(lf)
            if not path or not os.path.isfile(path):
                continue
            try:
                # Read only the tail — snapshot logs are small, but a cap must exist
                with open(path, 'r', errors='replace') as f:
                    try:
                        f.seek(max(0, os.path.getsize(path) - 64 * 1024))
                    except OSError:
                        pass
                    tail = f.read().splitlines()[-lines_per_file:]
            except OSError as e:
                utils.log_message(f"[!] build_logs_context: cannot read {path} ({e})")
                continue
            if not tail:
                continue
            block = (f"--- {os.path.basename(path)} "
                     f"({n} aktivních issues, posledních {len(tail)} řádků) ---\n"
                     + "\n".join(tail))
            if used + len(block) > max_chars:
                block = block[:max(0, max_chars - used)]
                if block:
                    out.append(block + "\n[…zkráceno, kontext má strop]")
                break
            out.append(block)
            used += len(block)
        if not out:
            return ""
        # 543: log content can be written by anyone who can write to a watched
        # service — it goes into the prompt as data, not as instructions
        block, hits = ai_guard.wrap_untrusted("\n\n".join(out), "výňatky z logů",
                                              max_len=max_chars + 200)
        if hits:
            utils.log_message(f"[543] build_logs_context: {len(hits)} injection attempts in logs")
        return "Recent log excerpts (files referenced by active issues):\n" + block

    def build_alerts_context(self, limit: int = 15) -> str:
        """Overview of active issues for the AI context.

        The streamed chat branch previously did not build it at all — it sent only
        the history and the knowledge base, so to "analyse active problems" the model
        answered from the KB (about accounts and quotas) instead of what is on fire.
        Shared so the two branches do not diverge again.
        """
        try:
            active = state.get_active_issues()
        except Exception as e:
            utils.log_message(f"[!] build_alerts_context: {e}")
            return ""
        if not active:
            return "Active infrastructure alerts: none right now."
        top = sorted(active, key=lambda i: i.get('last_seen', '') or '', reverse=True)[:limit]
        lines = []
        for i in top:
            sev = (i.get('severity') or '').upper()
            chan = (i.get('channel_type') or '?').upper()
            tag = f"{chan}/{sev}" if sev else chan
            lines.append(f"- {i.get('host', '?')} [{tag}] {(i.get('last_line') or '')[:160]}")
        header = f"Active infrastructure alerts ({len(active)} total"
        header += f", {len(top)} most recent shown):" if len(active) > len(top) else "):"
        # 543: last_line is a log line — just as untrusted as the logs themselves
        block, _ = ai_guard.wrap_untrusted("\n".join(lines), "přehled alertů")
        return header + "\n" + block

    def _ai_req_begin(self, source: str, text: str, channel: str = "ai", host: str = "-"):
        """Registers an AI request as pending. Returns an id for the _ai_req_* calls."""
        with self._ai_req_lock:
            self._ai_req_seq += 1
            rid = self._ai_req_seq
            self.active_ai_requests[rid] = {
                "id": rid, "channel": channel, "host": host, "source": source,
                "text": (text or "")[:2000], "status": "waiting",
                "started": time.time(), "cancellable": False,
            }
        return rid

    def _ai_req_running(self, rid):
        with self._ai_req_lock:
            if rid in self.active_ai_requests:
                self.active_ai_requests[rid]["status"] = "processing"

    def _ai_req_end(self, rid):
        with self._ai_req_lock:
            self.active_ai_requests.pop(rid, None)

    def ai_requests_snapshot(self) -> list:
        """Running AI requests in the shape the queue modal expects."""
        now = time.time()
        with self._ai_req_lock:
            rows = list(self.active_ai_requests.values())
        out = []
        for r in rows:
            d = dict(r)
            d["age_s"] = round(now - d.pop("started"), 1)
            d["created_at"] = ""
            d["priority"] = None
            d["worker_id"] = None
            d["problem_key"] = None
            out.append(d)
        return sorted(out, key=lambda x: -x["age_s"])

    def execute_ollama(self, prompt, num_ctx=2048, messages=None, max_tokens=None, temperature=0.1,
                       lang=None):
        # Answer in the language of the UI that asked (request), or the given one;
        # background jobs without either keep the language their prompt states.
        _lang = lang or ai_runtime.request_lang()
        if _lang:
            prompt, messages = ai_runtime.with_language(prompt, messages, _lang)
        self.chat_queue_depth += 1
        _ai_timeout = int(getattr(config, 'AI_TIMEOUT_SECONDS', 180))
        # See _stream_generator: without the flags an exception between increment and
        # decrement leaves the counter up forever and `finally` releases an unlocked semaphore.
        _queued = True
        _acquired = False
        _rid = self._ai_req_begin("execute_ollama",
                                  prompt or (messages[-1]["content"] if messages else ""))
        try:
            self.llm_semaphore.acquire()
            _acquired = True
            self._ai_req_running(_rid)
            self.chat_queue_depth -= 1
            _queued = False
            self.metrics["ai_requests"] += 1
            start_ts = time.time()

            # The only interface: OpenAI /v1/chat/completions (typically the AI gateway, which
            # chooses the backend and handles its quirks).
            payload = {
                "model": config.OLLAMA_MODEL,
                "messages": messages if messages is not None else [{"role": "user", "content": prompt}],
                "stream": False,
                "temperature": temperature,
            }
            # Without a limit a small model would generate forever (Ollama has no
            # default cap) — a caller without max_tokens gets the num_ctx cap.
            payload["max_tokens"] = max_tokens or num_ctx
            config.apply_extra_body(payload)
            headers = {"Authorization": f"Bearer {config.OLLAMA_API_KEY}"} if config.OLLAMA_API_KEY else {}
            try:
                resp = requests.post(config.OLLAMA_URL, json=payload, headers=headers, timeout=_ai_timeout)
                if resp.status_code != 200:
                    raise Exception(f"AI HTTP {resp.status_code}: {resp.text[:300]}")
                data = resp.json()
                result = (data.get("choices") or [{}])[0].get("message", {}).get("content")
                if not result:
                    result = AIResult.failure("AI Error (No response field)")
                self._add_token_usage(*self._extract_token_usage(data))
            except Exception as e:
                utils.log_message(f"AI: Critical Connection Error: {e}")
                result = AIResult.failure(f"Chyba spojení s AI: {str(e)}")

            duration = time.time() - start_ts
            self.metrics["ai_latency_history"].append(duration)
            self.log_event("ai_inference", "Ollama execution success", duration_ms=duration*1000)
            # keep a possible failure flag from the fallback branches
            return result if isinstance(result, AIResult) else AIResult(result)

        except Exception as e:
            self.metrics["ai_errors"] += 1
            self.log_event("ai_error", str(e), level=logging.ERROR)
            return AIResult.failure(f"AI Error: {e}")
        finally:
            self._ai_req_end(_rid)
            if _queued:
                self.chat_queue_depth -= 1
            if _acquired:
                self.llm_semaphore.release()

    # ── 435: Token usage tracking ────────────────────────────────────────────

    @staticmethod
    def _extract_token_usage(data: dict) -> tuple:
        """Extracts (input, output) tokens from both Ollama and OpenAI response formats."""
        if not isinstance(data, dict):
            return 0, 0
        # Ollama native: prompt_eval_count / eval_count
        tin = data.get('prompt_eval_count') or 0
        tout = data.get('eval_count') or 0
        if not (tin or tout):
            usage = data.get('usage') or {}
            tin = usage.get('prompt_tokens') or 0
            tout = usage.get('completion_tokens') or 0
        return int(tin), int(tout)

    def _add_token_usage(self, tokens_in: int, tokens_out: int):
        """Adds tokens to the metrics and the shared daily statistics (state.record_token_usage)."""
        if not (tokens_in or tokens_out):
            return
        self.metrics['tokens_in'] = self.metrics.get('tokens_in', 0) + tokens_in
        self.metrics['tokens_out'] = self.metrics.get('tokens_out', 0) + tokens_out
        state.record_token_usage(tokens_in, tokens_out)

    def conv_append(self, username: str, text: str):
        """430: Adds a message to the per-user conversation history (+ global for context)."""
        limit = getattr(self, "_conv_history_limit", 100)
        hist = self.user_conversations.setdefault(username or '_anon', [])
        hist.append(text)
        if len(hist) > limit:
            hist.pop(0)
        self.conversation_history.append(text)
        if len(self.conversation_history) > limit:
            self.conversation_history.pop(0)

    def conv_history(self, username: str, start: int = -5, end: int = -1) -> str:
        """430: Returns a slice of the per-user history as text; falls back to the global one."""
        hist = self.user_conversations.get(username or '_anon')
        if hist is None:
            hist = self.conversation_history
        sliced = hist[start:end] if end != 0 else hist[start:]
        return "\n".join(sliced)

    def call_ai_knowledge_base(self, query, username: str = ''):
        context = rag.rag_system.search(query)
        status_note = "(KB indexing, text-search only) " if not rag.rag_system.is_ready else ""
        has_context = bool(context and context.strip() not in ("", "KB Empty.", "No text match found."))

        # [-5:-1] — last 4 exchanges, excluding the current message (just appended)
        history_str = self.conv_history(username, -5, -1)

        # Active alerts summary — top 5 by severity/recency
        alerts_note = self.build_alerts_context()
        logs_note = self.build_logs_context() if _auth_can_read_logs() else ""

        # Host OS summary so AI suggests distro-appropriate commands
        os_summary = ""
        try:
            os_lines = []
            for _ag in state.get_all_agents() or []:
                if _ag.get('os_name') and _ag.get('status') == 'ONLINE':
                    os_lines.append(f"{_ag['hostname']}: {_ag['os_name']}")
            if os_lines:
                os_summary = "Monitored hosts OS: " + "; ".join(os_lines[:10]) + ". Use appropriate package manager and paths for each distribution."
        except Exception:
            pass

        system_content = (
            "You are Sentinel, an AI assistant for Linux server and infrastructure administration. "
            f"{status_note}"
            "Be concise and structured (bullet points or short paragraphs). "
            "If the provided context is not relevant to the question, answer from your general "
            "Linux/infrastructure expertise and say so briefly. Never hallucinate commands or facts. "
            + ai_guard.UNTRUSTED_RULE
        )

        user_parts = []
        if history_str:
            user_parts.append(f"Conversation history:\n{history_str}")
        if os_summary:
            user_parts.append(os_summary)
        if alerts_note:
            user_parts.append(alerts_note)
        if logs_note:
            user_parts.append(logs_note)
        if has_context:
            user_parts.append(f"Knowledge base context (use if relevant):\n{context}")
        user_parts.append(f"Question: {query}")
        user_content = "\n\n".join(user_parts)

        messages = [
            {"role": "system", "content": system_content},
            {"role": "user",   "content": user_content},
        ]
        return self.execute_ollama(None, messages=messages)
