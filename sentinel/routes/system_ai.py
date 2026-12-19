"""Routes of the system blueprint: ai. Registered from routes/system.py."""
import logging
import threading
import os
import re
import json
import subprocess
import yaml
from flask import request, jsonify, g
from ..auth import requires_auth
from .. import state, config, rag

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    @bp.route('/api/ai/eval/run', methods=['POST'])
    @requires_auth
    def api_ai_eval_run():
        """434: Runs the AI eval suite in the background (admin). Result in /api/ai/eval/results."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import ai_evals
        if not ai_evals.start_background_run(service):
            return jsonify({"status": "already_running", **ai_evals.status()}), 409
        return jsonify({"status": "started", "tests": len(ai_evals.load_evals())})

    @bp.route('/api/ai/eval/results', methods=['GET'])
    @requires_auth
    def api_ai_eval_results():
        """434: Eval run history (last 10) + state of the running one."""
        from .. import ai_evals
        try:
            raw = state.get_setting('ai_eval_results')
            history = json.loads(raw) if raw else []
        except Exception:
            history = []
        return jsonify({"runs": history, "running": ai_evals.status()})

    @bp.route('/api/rag/reindex', methods=['POST'])
    @requires_auth
    def api_rag_reindex():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            if not hasattr(rag, 'rag_system'):
                return jsonify({"error": "RAG system is not initialised"}), 500
            rag.rag_system.is_ready = False
            threading.Thread(
                target=rag.rag_system.ingest_knowledge_base,
                daemon=True, name="RAG-HotReload"
            ).start()
            logger.info(f"[rag_reindex] Started by user {g.username}")
            return jsonify({"status": "ok", "message": "Re-indexace spuštěna v pozadí"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/rag/status', methods=['GET'])
    @requires_auth
    def api_rag_status():
        if not hasattr(rag, 'rag_system'):
            return jsonify({"ready": False, "status": "Neinicializováno"})
        return jsonify({
            "ready": rag.rag_system.is_ready,
            "status": rag.rag_system.get_status(),
        })

    @bp.route('/api/rag/info', methods=['GET'])
    @requires_auth
    def api_rag_info():
        rs = rag.rag_system
        rm = rs.get_metrics() if hasattr(rs, 'get_metrics') else {}
        using_vector = bool(rs.client and rs.collection) if hasattr(rs, 'client') else False
        status = rs.get_status() if hasattr(rs, 'get_status') else 'unknown'
        return jsonify({
            "status": status,
            "provider": "ChromaDB + nomic-embed-text" if using_vector else "BM25 Text Search",
            "model": rm.get('rag_model', getattr(config, 'OLLAMA_MODEL', 'unknown')),
            "docs": rm.get('rag_db_items', 0),
            "chunks": rm.get('rag_chunks_loaded', 0),
            "kb_file": config.KB_FILE_PATH,
            "chroma_path": config.CHROMADB_PATH,
            "avg_latency": rm.get('rag_avg_time', 'N/A'),
            "total_queries": rm.get('rag_total_vectors', 0),
        })

    @bp.route('/api/queue/details', methods=['GET'])
    @requires_auth
    def api_queue_details():
        from datetime import datetime as _dt
        workers = getattr(config, 'WORKER_THREADS', 2)
        m = service.get_detailed_metrics()
        return jsonify({
            "pending": service.chat_queue_depth,
            "db_pending": state.get_queue_depth(),
            "workers": workers,
            "ai_latency": m.get('ai_lat', 'N/A'),
            "ai_requests_total": service.metrics.get('ai_requests', 0),
            "ai_errors_total": service.metrics.get('ai_errors', 0),
            # First what is running now — the "AI queue" counter counts exactly this.
            # Previously the DB table task_queue was listed next to it, so the modal
            # showed "AI queue: 1" above the message "Queue is empty".
            "requests": service.ai_requests_snapshot() + state.get_queue_items(),
            "server_time": _dt.now().strftime("%Y-%m-%d %H:%M:%S"),
        })

    @bp.route('/api/queue/<int:item_id>', methods=['DELETE'])
    @requires_auth
    def api_queue_cancel(item_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        ok = state.cancel_queue_item(item_id)
        if ok:
            return jsonify({"status": "ok"})
        return jsonify({"status": "error", "message": "Item not found or already processing"}), 404

    @bp.route('/api/queue/workers', methods=['POST'])
    @requires_auth
    def api_queue_set_workers():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        data = request.json or {}
        n = int(data.get('workers', 1))
        if not (1 <= n <= 16):
            return jsonify({"status": "error", "message": "Workers must be 1–16"}), 400
        config.WORKER_THREADS = n
        # Persist to YAML config
        try:
            with open(config.CONFIG_PATH, 'r') as f:
                cfg_data = yaml.safe_load(f) or {}
            cfg_data['worker_threads'] = n
            with open(config.CONFIG_PATH, 'w') as f:
                yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
        except Exception as e:
            return jsonify({"status": "ok", "workers": n, "warning": f"Config not persisted: {e}"})
        return jsonify({"status": "ok", "workers": n, "note": "Změna počtu workerů se projeví po restartu služby"})

    # ── AI: overview and AI gateway (AI window in the top bar) ──────────────────
    def _gateway_get(url, path_suffix, api_key_value, timeout=5):
        import requests as _req
        h = {"Authorization": f"Bearer {api_key_value}"} if api_key_value else {}
        r = _req.get(url.rstrip('/') + path_suffix, headers=h, timeout=timeout)
        try:
            data = r.json()
        except ValueError:
            data = None
        return r.status_code, data

    @bp.route('/api/ai/overview', methods=['GET'])
    @requires_auth
    def api_ai_overview():
        """AI status for the toolbar window: mode, model, state of the gateway and its backends."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        mode_name = "gateway" if config.AI_GATEWAY_ENABLED else "direct"
        out = {
            "mode": mode_name,
            "model": config.OLLAMA_MODEL,
            "url": config.OLLAMA_URL,
            "num_ctx": config.OLLAMA_NUM_CTX,
            "extra_body": config.OLLAMA_EXTRA_BODY or {},
            "workers": config.WORKER_THREADS,
            "auto_remediation_enabled": bool(getattr(config, 'AUTO_REMEDIATION_ENABLED', False)),
            "auto_remediation_scope": getattr(config, 'AUTO_REMEDIATION_SCOPE', ''),
            "auto_severity_enabled": bool(getattr(config, 'AUTO_SEVERITY_ENABLED', False)),
            "gateway": {
                "enabled": config.AI_GATEWAY_ENABLED,
                "url": config.AI_GATEWAY_URL,
                "api_key_set": bool(config.AI_GATEWAY_API_KEY),
                "reachable": False,
            },
        }
        if config.AI_GATEWAY_URL:
            try:
                code, data = _gateway_get(config.AI_GATEWAY_URL, "/status", config.AI_GATEWAY_API_KEY)
                out["gateway"]["reachable"] = True
                if code == 200 and isinstance(data, dict):
                    out["gateway"]["version"] = data.get("version")
                    out["gateway"]["backends"] = data.get("backends") or []
                    out["gateway"]["routes"] = data.get("routes") or {}
                else:
                    out["gateway"]["error"] = f"HTTP {code}"
            except Exception as e:
                out["gateway"]["error"] = type(e).__name__
        return jsonify(out)

    @bp.route('/api/ai/gateway/test', methods=['POST'])
    @requires_auth
    def api_ai_gateway_test():
        """Checks the gateway: /health and the model list. Without api_key the stored one is used."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "superadmin required"}), 403
        d = request.json or {}
        url = str(d.get("url") or config.AI_GATEWAY_URL or "").strip().rstrip('/')
        if url.endswith('/v1'):
            url = url[:-3]
        if not re.match(r'^https?://[^\s/]+', url):
            return jsonify({"status": "error", "message": "url must start with http:// or https://"}), 400
        api_key_value = str(d.get("api_key") or config.AI_GATEWAY_API_KEY or "")
        try:
            health_code, health = _gateway_get(url, "/health", "")
            models_code, models = _gateway_get(url, "/v1/models", api_key_value)
        except Exception as e:
            return jsonify({"status": "error", "message": f"gateway unreachable: {type(e).__name__}"}), 200
        if models_code == 401:
            return jsonify({"status": "error", "message": "gateway rejected the key (401)", "health": health}), 200
        model_ids = [m.get("id") for m in (models or {}).get("data", []) if isinstance(m, dict)] if models_code == 200 else []
        return jsonify({"status": "ok" if health_code == 200 else "degraded", "health": health, "models": model_ids})

    @bp.route('/api/ai/gateway', methods=['POST'])
    @requires_auth
    def api_ai_gateway_save():
        """Stores the ai_gateway section in config.yaml. The key is write-only: empty = keep."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "superadmin required"}), 403
        d = request.json or {}
        url = str(d.get("url") or "").strip().rstrip('/')
        if url and not re.match(r'^https?://[^\s/]+', url):
            return jsonify({"status": "error", "message": "url must start with http:// or https://"}), 400
        enabled = bool(d.get("enabled"))
        if enabled and not url:
            return jsonify({"status": "error", "message": "url is required to enable"}), 400
        cfg_path = str(config.CONFIG_PATH)
        try:
            with open(cfg_path) as f:
                cfg_yaml = yaml.safe_load(f) or {}
            section = cfg_yaml.get('ai_gateway') if isinstance(cfg_yaml.get('ai_gateway'), dict) else {}
            section['enabled'] = enabled
            section['url'] = url
            if d.get("clear_api_key"):
                section.pop('api_key', None)
            elif d.get("api_key"):
                section['api_key'] = str(d["api_key"])
            cfg_yaml['ai_gateway'] = section
            with open(cfg_path, 'w') as f:
                yaml.dump(cfg_yaml, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
            config.load_config()
        except Exception as e:
            return jsonify({"status": "error", "message": f"saving failed: {e}"}), 500
        service.log_event("config_update", f"AI gateway: enabled={enabled} url={url}", user=g.username)
        return jsonify({"status": "ok", "enabled": config.AI_GATEWAY_ENABLED, "url": config.AI_GATEWAY_URL,
                        "api_key_set": bool(config.AI_GATEWAY_API_KEY)})

    @bp.route('/api/benchmark/models', methods=['GET'])
    @requires_auth
    def api_benchmark_models():
        """List available models from the Ollama/OpenAI-compatible endpoint."""
        import requests as _req
        base = config.OLLAMA_URL.replace('/v1/chat/completions', '').replace('/chat/completions', '')
        models_url = base.rstrip('/') + '/v1/models'
        try:
            resp = _req.get(models_url, timeout=8,
                           headers={"Authorization": f"Bearer {config.OLLAMA_API_KEY}"} if config.OLLAMA_API_KEY else {})
            data = resp.json()
            models = [m.get('id') or m.get('name','') for m in data.get('data', [])]
            models = sorted(set(m for m in models if m))
        except Exception:
            models = []
        return jsonify({"status": "ok", "models": models, "current": config.OLLAMA_MODEL})

    def _sweep_levels(max_para, sweep_mode):
        """Geometric parallelism levels 1,2,4,… up to max_para."""
        if not sweep_mode:
            return [max_para]
        levels, p = [], 1
        while p <= max_para:
            levels.append(p)
            p *= 2
        if max_para not in levels:
            levels.append(max_para)
        return levels

    @bp.route('/api/benchmark/run', methods=['POST'])
    @requires_auth
    def api_benchmark_run():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        import time as _time
        import threading as _threading
        import requests as _req

        data = request.json or {}
        model_override = data.get('model', '').strip()
        auto_all    = bool(data.get('auto_all', False))   # test all available models
        prompt_text = data.get('prompt', '').strip() or (
            "You are a concise log analysis assistant. Analyze this log entry in exactly 3 sentences:\n"
            "Jul 03 00:00:01 node01 kernel: Out of memory: Kill process 12345 (java) score 900 or sacrifice child\n"
            "Include: what event occurred, severity level, recommended immediate action."
        )
        sweep_mode  = bool(data.get('sweep', False))
        iterations  = max(1, min(int(data.get('iterations', 2)), 10))
        max_para    = max(1, min(int(data.get('max_parallel', 2)), 16))

        if auto_all:
            # Fetch available models first
            base = config.OLLAMA_URL.replace('/v1/chat/completions','').replace('/chat/completions','')
            models_url = base.rstrip('/') + '/v1/models'
            bm_hdrs = {"Content-Type": "application/json"}
            if config.OLLAMA_API_KEY:
                bm_hdrs["Authorization"] = f"Bearer {config.OLLAMA_API_KEY}"
            _SKIP_PATTERNS = ('embed', 'proxy', 'vision', 'whisper', 'tts', 'dall-e')
            try:
                r_m = _req.get(models_url, timeout=10, headers=bm_hdrs)
                avail = [m.get('id') or m.get('name','') for m in r_m.json().get('data',[])]
                avail = sorted(set(
                    m for m in avail
                    if m and not any(p in m.lower() for p in _SKIP_PATTERNS)
                ))
            except Exception:
                avail = [config.OLLAMA_MODEL]
            if not avail:
                avail = [config.OLLAMA_MODEL]
        else:
            avail = None  # single model mode


        _bm_headers = {"Content-Type": "application/json"}
        if config.OLLAMA_API_KEY:
            _bm_headers["Authorization"] = f"Bearer {config.OLLAMA_API_KEY}"

        def _run_batch(model_name, parallel_count, iter_count):
            batch_results = []
            lock = _threading.Lock()

            def _run_one(idx):
                t0 = _time.time()
                try:
                    payload = {
                        "model": model_name,
                        "messages": [
                            {"role": "system", "content": "You are a concise log analysis assistant."},
                            {"role": "user", "content": prompt_text}
                        ],
                        "stream": False, "temperature": 0.2
                    }
                    config.apply_extra_body(payload)
                    resp = _req.post(config.OLLAMA_URL, json=payload, headers=_bm_headers, timeout=180)
                    resp.raise_for_status()
                    d = resp.json()
                    resp_text = (d.get("choices",[{}])[0].get("message",{}).get("content","") or
                                 d.get("message",{}).get("content",""))
                    elapsed = round(_time.time() - t0, 3)
                    with lock:
                        batch_results.append({
                            "idx": idx, "elapsed": elapsed, "ok": True,
                            "resp_len": len(resp_text),
                        })
                except Exception as ex:
                    elapsed = round(_time.time() - t0, 3)
                    with lock:
                        batch_results.append({"idx": idx, "elapsed": elapsed, "ok": False, "error": str(ex)[:120]})

            total_t0 = _time.time()
            for i in range(iter_count):
                threads = [_threading.Thread(target=_run_one, args=(i*parallel_count+j,), daemon=True)
                           for j in range(parallel_count)]
                for t in threads: t.start()
                for t in threads: t.join(timeout=180)
            total_elapsed = round(_time.time() - total_t0, 3)

            ok = [r for r in batch_results if r["ok"]]
            avg = round(sum(r["elapsed"] for r in ok) / len(ok), 3) if ok else None
            mn  = round(min(r["elapsed"] for r in ok), 3) if ok else None
            mx  = round(max(r["elapsed"] for r in ok), 3) if ok else None
            tp  = round(len(ok) / total_elapsed, 3) if total_elapsed > 0 else 0
            avg_len = round(sum(r.get("resp_len",0) for r in ok) / len(ok)) if ok else 0
            return {
                "parallel": parallel_count,
                "results": batch_results,
                "summary": {
                    "total_elapsed": total_elapsed,
                    "ok": len(ok),
                    "errors": len(batch_results) - len(ok),
                    "avg_s": avg, "min_s": mn, "max_s": mx,
                    "throughput_rps": tp,
                    "avg_resp_len": avg_len,
                },
            }

        def _test_model(model_name):
            """Test a single model with sweep or fixed parallelism."""
            lvls = _sweep_levels(max_para, sweep_mode)
            sweep_res = [_run_batch(model_name, lvl, iterations) for lvl in lvls]
            best = max(sweep_res, key=lambda x: x["summary"]["throughput_rps"])
            return {"model": model_name, "levels": sweep_res, "best": best}

        if auto_all:
            # auto_all: fixed 1 iteration, no sweep — a model comparison, not a stress test
            _auto_iters = 1

            def _test_model_auto(model_name, timeout_s=60):
                """Quick single-level test for auto_all with a wall-clock timeout."""
                result_box = [None]
                err_box    = [None]
                def _worker():
                    try:
                        result_box[0] = _run_batch(model_name, 1, _auto_iters)
                    except Exception as ex:
                        err_box[0] = str(ex)[:120]
                t = _threading.Thread(target=_worker, daemon=True)
                t.start(); t.join(timeout=timeout_s)
                if t.is_alive():
                    return None, f"timeout after {timeout_s}s"
                return result_box[0], err_box[0]

            all_model_results = []
            for mdl in avail:
                lvl_res, err = _test_model_auto(mdl)
                if err or lvl_res is None:
                    all_model_results.append({"model": mdl, "levels": [], "best": {}, "error": err or "timeout"})
                else:
                    all_model_results.append({"model": mdl, "levels": [lvl_res], "best": lvl_res})

            # Recommendation: model with best (throughput balanced with quality)
            scored = []
            for mr in all_model_results:
                s = mr.get("best", {}).get("summary", {})
                tp = s.get("throughput_rps", 0) or 0
                avg = s.get("avg_s") or 9999
                ql = s.get("avg_resp_len", 0) or 0
                # Score = throughput * quality_factor / latency
                score = tp * min(ql / 100, 3) / max(avg, 0.1) if tp > 0 else 0
                scored.append((score, mr["model"], tp, avg, ql))
            scored.sort(reverse=True)
            if scored:
                best_score, best_model, best_tp, best_avg, best_ql = scored[0]
                recommendation = (
                    f"<span data-i18n='sv_bench_recommended_model'>Doporučený model:</span> <b>{best_model}</b> — "
                    f"avg {best_avg}s/req, {best_tp} r/s, ~{best_ql} <span data-i18n='sv_bench_chars_per_reply'>znaků/odpověď</span>. "
                    f"<span data-i18n='sv_bench_score'>Skóre (výkon×kvalita):</span> {round(best_score,3)}."
                )
            else:
                recommendation = "<span data-i18n='sv_bench_no_results'>Žádné výsledky.</span>"

            return jsonify({
                "status": "ok",
                "auto_all": True,
                "models": [r["model"] for r in all_model_results],
                "model_results": all_model_results,
                "recommendation": recommendation,
            })

        # --- Single model mode ---
        sweep_results = []
        act_model = model_override or config.OLLAMA_MODEL
        lvls = _sweep_levels(max_para, sweep_mode)
        for lvl in lvls:
            sweep_results.append(_run_batch(act_model, lvl, iterations))

        # Overall recommendation based on best throughput level
        best = max(sweep_results, key=lambda x: x["summary"]["throughput_rps"])
        avg_best = best["summary"]["avg_s"]
        if avg_best is None:
            recommendation = "<span data-i18n='sv_bench_failed'>Nepodařilo se získat výsledky — zkontrolujte dostupnost modelu.</span>"
        elif avg_best < 5:
            recommendation = (f"<span data-i18n='sv_bench_excellent'>Výborný výkon</span> ({avg_best}s/req). "
                              f"<span data-i18n='sv_bench_optimal_parallel'>Optimální paralelismus:</span> {best['parallel']}. "
                              f"<span data-i18n='sv_bench_more_workers'>Lze nasadit více workerů.</span>")
        elif avg_best < 15:
            recommendation = (f"<span data-i18n='sv_bench_good'>Dobrý výkon</span> ({avg_best}s/req). "
                              f"<span data-i18n='sv_bench_optimal_parallel'>Optimální paralelismus:</span> {best['parallel']}. "
                              f"<span data-i18n='sv_bench_production_ready'>Vhodné pro produkci.</span>")
        elif avg_best < 30:
            recommendation = (f"<span data-i18n='sv_bench_average'>Průměrný výkon</span> ({avg_best}s/req). "
                              f"<span data-i18n='sv_bench_faster_model'>Zvažte rychlejší model nebo více VRAM.</span>")
        else:
            recommendation = (f"<span data-i18n='sv_bench_slow'>Pomalý výkon</span> ({avg_best}s/req). "
                              f"<span data-i18n='sv_bench_smaller_model'>Doporučen menší model nebo GPU akcelerace.</span>")

        return jsonify({
            "status": "ok",
            "model": model_override or config.OLLAMA_MODEL,
            "sweep": sweep_mode,
            "iterations": iterations,
            "levels": sweep_results,
            "recommendation": recommendation,
        })

    # ── KB Management ──────────────────────────────────────────────────────

    @bp.route('/api/kb/reindex', methods=['POST'])
    @requires_auth
    def api_kb_reindex():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        import threading as _th
        build_script = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'build_kb.py')
        def _run():
            try:
                # --auto: without a TTY build_kb.py would fall into the interactive menu
                # and on EOFError end with rc=0 without building anything
                r = subprocess.run(
                    ['python3', build_script, '--auto'],
                    capture_output=True, text=True, timeout=120
                )
                logger.info(f"KB reindex: rc={r.returncode} {r.stdout[-200:] if r.stdout else ''}")
            except Exception as e:
                logger.error(f"KB reindex failed: {e}")
        _th.Thread(target=_run, daemon=True, name="KB-Reindex").start()
        service.log_event("kb_reindex", "KB reindex triggered", user=g.username)
        return jsonify({"status": "ok", "message": "Reindex started in background"})

    @bp.route('/api/kb/files', methods=['GET'])
    @requires_auth
    def api_kb_files():
        base = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        source_dirs = [
            ('docs', os.path.join(base, 'docs')),
            ('admindocs', os.path.join(base, 'admindocs')),
            ('uploads', os.path.join(base, 'learning_knowledge_base')),
        ]
        SUPPORTED_EXT = {'.md', '.txt', '.pdf', '.docx', '.csv', '.json'}
        files = []
        for dir_label, dir_path in source_dirs:
            if not os.path.isdir(dir_path):
                continue
            for fname in sorted(os.listdir(dir_path)):
                fpath = os.path.join(dir_path, fname)
                if not os.path.isfile(fpath):
                    continue
                ext = os.path.splitext(fname)[1].lower()
                if ext not in SUPPORTED_EXT:
                    continue
                size = os.path.getsize(fpath)
                files.append({'name': fname, 'dir': dir_label, 'size': size,
                              'size_str': f"{size/1024:.1f} KB" if size < 1024*1024 else f"{size/1024/1024:.2f} MB"})
        return jsonify({"files": files})

    @bp.route('/api/kb/search', methods=['GET'])
    @requires_auth
    def api_kb_search():
        """217: Fulltext search through KB files (plain grep, no RAG)."""
        q = request.args.get('q', '').strip()
        if not q or len(q) < 2:
            return jsonify({"results": [], "error": "Query too short"})
        base = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        source_dirs = [
            os.path.join(base, 'docs'),
            os.path.join(base, 'admindocs'),
            os.path.join(base, 'learning_knowledge_base'),
        ]
        kb_file = config.KB_FILE_PATH
        TEXT_EXT = {'.md', '.txt', '.csv', '.json'}
        results = []
        q_lower = q.lower()

        def _search_file(fpath, fname):
            try:
                with open(fpath, 'r', errors='ignore') as f:
                    lines = f.readlines()
                hits = []
                for ln, line in enumerate(lines, 1):
                    if q_lower in line.lower():
                        ctx = line.strip()[:200]
                        hits.append({'line': ln, 'text': ctx})
                        if len(hits) >= 5:
                            break
                if hits:
                    results.append({'file': fname, 'hits': hits})
            except Exception:
                pass

        if os.path.isfile(kb_file):
            _search_file(kb_file, os.path.basename(kb_file))

        for d in source_dirs:
            if not os.path.isdir(d): continue
            for fname in sorted(os.listdir(d)):
                if os.path.splitext(fname)[1].lower() not in TEXT_EXT: continue
                _search_file(os.path.join(d, fname), fname)
                if len(results) >= 15:
                    break

        return jsonify({"results": results[:15], "query": q})

    @bp.route('/api/kb/upload', methods=['POST'])
    @requires_auth
    def api_kb_upload():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        if 'file' not in request.files:
            return jsonify({"status": "error", "message": "No file"}), 400
        f = request.files['file']
        fname = f.filename or ''
        ext = os.path.splitext(fname)[1].lower()
        ALLOWED = {'.md', '.txt', '.pdf', '.docx', '.csv', '.json'}
        if ext not in ALLOWED:
            return jsonify({"status": "error", "message": f"Unsupported format ({ext}). Allowed: {', '.join(ALLOWED)}"}), 400
        safe_name = re.sub(r'[^\w.\-]', '_', os.path.basename(fname))
        upload_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'learning_knowledge_base')
        os.makedirs(upload_dir, exist_ok=True)
        dest = os.path.join(upload_dir, safe_name)
        f.save(dest)
        service.log_event("kb_upload", f"Uploaded KB file: {safe_name}", user=g.username)
        return jsonify({"status": "ok", "filename": safe_name})

    @bp.route('/api/kb/delete', methods=['POST'])
    @requires_auth
    def api_kb_delete():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        fname = (request.json or {}).get('filename', '').strip()
        if not fname or '/' in fname or '..' in fname:
            return jsonify({"status": "error", "message": "Invalid filename"}), 400
        upload_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'learning_knowledge_base')
        fpath = os.path.join(upload_dir, fname)
        if not os.path.isfile(fpath):
            return jsonify({"status": "error", "message": "File not found"}), 404
        os.remove(fpath)
        service.log_event("kb_delete", f"Deleted KB file: {fname}", user=g.username)
        return jsonify({"status": "ok"})
