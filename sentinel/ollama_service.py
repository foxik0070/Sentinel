import sys
import time
import asyncio
import requests
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from . import config
from . import state
from . import utils
from . import actions

# Prevent concurrent LLM calls that exhaust VRAM.
_llm_semaphore = threading.Semaphore(1)

def get_ollama_location():
    return config.OLLAMA_URL

def get_ollama_type():
    return "AI gateway" if config.AI_GATEWAY_ENABLED else "OpenAI API"

def ollama_monitor(interval: int = 300):
    fail_count = 0
    max_retries_before_alert = 3

    check_url = config.OLLAMA_URL.replace("/chat/completions", "/models") if config.OLLAMA_URL else None

    utils.log_message(f"Starting AI Monitor (Interval: {interval}s)")

    while not state.shutdown_event.is_set():
        try:
            headers = {"Authorization": f"Bearer {config.OLLAMA_API_KEY}"} if config.OLLAMA_API_KEY else {}
            resp = requests.get(check_url, headers=headers, timeout=10)
            if resp.status_code not in [200, 404]:
                raise ConnectionError(f"HTTP Status {resp.status_code}")

            if fail_count > 0:
                utils.log_message("AI service recovered.")
                fail_count = 0
        except Exception as e:
            fail_count += 1
            if fail_count == max_retries_before_alert:
                utils.send_to_teams(f"⚠️ <b>CRITICAL:</b> AI Engine unreachable: {e}", "general")
        finally:
            for _ in range(interval):
                if state.shutdown_event.is_set(): break
                time.sleep(1)

# --- WORKER LOGIC ---

def _record_tokens(data: dict):
    """435: Zaznamenej token usage z Ollama/OpenAI odpovědi (sdílená statistika)."""
    try:
        tin = data.get('prompt_eval_count') or (data.get('usage') or {}).get('prompt_tokens') or 0
        tout = data.get('eval_count') or (data.get('usage') or {}).get('completion_tokens') or 0
        state.record_token_usage(int(tin), int(tout))
    except Exception:
        pass

# System zprava podle typu ulohy: JSON ulohy maji vracet jen JSON. K nim se
# posila i response_format; backendy, ktere ho ignoruji, resi AI brana.
_SYSTEM_PODLE_ULOHY = {
    "remediation_request": "Reply with a single JSON object and nothing else. No prose, no markdown.",
    "severity_classify": "Reply with exactly one word: critical, high, medium or low.",
}


def process_single_task(item):
    """Agnostic Task Processor. Does not care what it processes, only relies on channel config."""
    _ai_timeout = int(getattr(config, "AI_TIMEOUT_SECONDS", 180))
    if isinstance(item, dict):
        line = item.get("text", "")
        target_channel = item.get("channel", "general")
        line_type = item.get("type", "info")
        context = item.get("context")
    else:
        # Fallback for old tuples
        line = item[0]
        line_type = item[1] if len(item) > 1 else "problem"
        context = item[2] if len(item) > 2 else None
        target_channel = "general"

    if line_type in ["ai_request", "tests"]:
        prompt_text = line
    else:
        # Load from dynamic PROMPTS config
        raw_prompt = config.PROMPTS.get(target_channel, config.PROMPTS.get("default", "Analyze: {line}"))
        prompt_text = raw_prompt.replace("{line}", line)

    try:
        text = ""
        with _llm_semaphore:
            source = (context or {}).get("source")
            payload = {
                "model": config.OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": _SYSTEM_PODLE_ULOHY.get(source, "You are a pragmatic system analysis engine.")},
                    {"role": "user", "content": prompt_text}
                ],
                "stream": False,
                "temperature": 0.2
            }
            if source == "remediation_request":
                payload["response_format"] = {"type": "json_object"}
            config.apply_extra_body(payload)
            headers = {"Content-Type": "application/json"}
            if config.OLLAMA_API_KEY:
                headers["Authorization"] = f"Bearer {config.OLLAMA_API_KEY}"

            resp = requests.post(config.OLLAMA_URL, json=payload, headers=headers, timeout=_ai_timeout)
            resp.raise_for_status()

            data = resp.json()
            text = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") or ""
            _record_tokens(data)

        text = text.strip()
        if text:
            utils.ollama_logger.info(f"CH: {target_channel} | RESP: {len(text)} chars")
            if context and context.get("source") == "remediation_request":
                actions.process_ai_proposal(context, text)
            elif context and context.get("source") == "severity_classify":
                _apply_auto_severity(context, text)
            else:
                utils.send_to_teams(text, target_channel)
        return True

    except Exception as e:
        utils.ollama_logger.error(f"Task Failed: {e}")
        return False

def _apply_auto_severity(context, text):
    """Parse LLM severity response and update the issue in DB (only if severity still unset)."""
    import re as _re
    words = _re.findall(r'\b(critical|high|medium|low)\b', text.lower())
    if not words:
        return
    sev = words[0]
    key = context.get('problem_key')
    if not key:
        return
    try:
        conn = state._get_conn()
        conn.execute("UPDATE problems SET severity=? WHERE key=? AND (severity IS NULL OR severity='')", (sev, key))
        conn.commit(); conn.close()
        utils.ollama_logger.info(f"Auto-severity: {key} → {sev}")
    except Exception as e:
        utils.ollama_logger.error(f"Auto-severity update failed: {e}")

def worker_thread_loop(worker_id):
    utils.ollama_logger.info(f"Worker {worker_id} started.")
    
    while not state.shutdown_event.is_set():
        try:
            task = state.fetch_next_task(worker_id)
            
            if task:
                task_id = task['id']
                payload = task['payload']
                process_single_task(payload)
                state.complete_task(task_id)
            else:
                for _ in range(2): 
                    if state.shutdown_event.is_set(): break
                    time.sleep(1)
                
        except Exception as e:
            utils.ollama_logger.error(f"Worker {worker_id} error: {e}")
            time.sleep(5)
            
    utils.ollama_logger.info(f"Worker {worker_id} stopping.")

async def _task_watchdog(max_age_seconds: int = 0):
    """Periodic watchdog: resets tasks stuck in 'processing' longer than max_age_seconds back to pending."""
    from datetime import datetime, timedelta, timezone
    while not state.shutdown_event.is_set():
        await asyncio.sleep(60)
        try:
            # Delší než wait_for cap ve workeru — watchdog je až poslední záchrana
            if max_age_seconds <= 0:
                max_age_seconds = 2 * int(getattr(config, "AI_TIMEOUT_SECONDS", 180)) + 120
            # UTC — fetch_next_task ukládá processed_at jako aware UTC isoformat
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).isoformat()
            with state.db_lock:
                conn = state._get_conn()
                n = conn.execute(
                    "UPDATE task_queue SET status='pending', worker_id=NULL "
                    "WHERE status='processing' AND processed_at < ?",
                    (cutoff,)
                ).rowcount
                conn.commit()
                conn.close()
            if n > 0:
                utils.ollama_logger.warning(f"[TaskWatchdog] Reset {n} stuck task(s) to pending (age > {max_age_seconds}s)")
        except Exception as e:
            utils.ollama_logger.error(f"[TaskWatchdog] Error: {e}")


async def _async_worker_loop(worker_id: str, loop_semaphore: asyncio.Semaphore):
    """Async coroutine worker — fetches and processes tasks via executor for blocking calls.
    Uses loop_semaphore to limit concurrent AI calls."""
    loop = asyncio.get_event_loop()
    utils.ollama_logger.info(f"AsyncWorker {worker_id} started.")
    while not state.shutdown_event.is_set():
        task = await loop.run_in_executor(None, state.fetch_next_task, worker_id)
        if task:
            try:
                async with loop_semaphore:
                    await asyncio.wait_for(
                        loop.run_in_executor(None, process_single_task, task['payload']),
                        timeout=2.0 * float(getattr(config, "AI_TIMEOUT_SECONDS", 180)) + 30.0
                    )
            except asyncio.TimeoutError:
                utils.ollama_logger.error(f"AsyncWorker {worker_id}: task {task['id']} timed out — resetting to pending")
                try:
                    with state.db_lock:
                        conn = state._get_conn()
                        conn.execute("UPDATE task_queue SET status='pending', worker_id=NULL WHERE id=?", (task['id'],))
                        conn.commit()
                        conn.close()
                except Exception:
                    pass
                continue
            except Exception as e:
                utils.ollama_logger.error(f"AsyncWorker {worker_id}: task {task['id']} error: {e}")
            await loop.run_in_executor(None, state.complete_task, task['id'])
        else:
            await asyncio.sleep(1)
    utils.ollama_logger.info(f"AsyncWorker {worker_id} stopping.")


def start_threads():
    utils.log_message(f"Starting AI Pool ({config.WORKER_THREADS} workers, asyncio)...")

    monitor_thread = threading.Thread(target=ollama_monitor, daemon=True, name="Sentinel-Monitor")
    monitor_thread.start()

    # Soubeznost backendu (napr. NPU karta = 1) hlida AI brana.
    max_concurrent = config.WORKER_THREADS

    def _run_async_workers():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        semaphore = asyncio.Semaphore(max_concurrent)
        workers = [
            _async_worker_loop(f"W-{i}", semaphore) for i in range(config.WORKER_THREADS)
        ] + [_task_watchdog()]
        try:
            loop.run_until_complete(asyncio.gather(*workers))
        except Exception as e:
            utils.log_message(f"AsyncWorker loop error: {e}")
        finally:
            loop.close()
        utils.log_message("AsyncWorker Pool stopped.")

    supervisor_thread = threading.Thread(target=_run_async_workers, daemon=True, name="Sentinel-Supervisor")
    supervisor_thread.start()

    return supervisor_thread, monitor_thread
