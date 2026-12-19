"""Issue routes: merge, reanalyze, incidents, diagnostics, recheck, fix attempts, remediation."""
import base64
import html
import logging
import json
from flask import request, jsonify, g
from ..auth import requires_auth, int_param
from .. import (state, config, analytics, actions, diagnostics, fix_verify,
                remediation, issue_lifecycle, ai_guard)

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    # ── Issue Merge ─────────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/merge', methods=['POST'])
    @requires_auth
    def api_issue_merge(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: primary_key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        target_b64 = (request.json or {}).get('target_key_b64', '')
        try: linked_key = base64.b64decode(target_b64).decode()
        except Exception: return jsonify({"error": "bad target_key"}), 400
        ok = state.merge_issues(primary_key, linked_key, g.username)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Issue Re-analyze ────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/reanalyze', methods=['POST'])
    @requires_auth
    def api_issue_reanalyze(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        # Load the issue
        try:
            conn = state._get_conn()
            row = conn.execute(
                "SELECT plugin_name, host, last_line, channel_type, first_seen FROM problems WHERE key=?", (key,)
            ).fetchone()
            conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        if not row:
            return jsonify({"error": "Issue not found"}), 404
        plugin, host, last_line, channel, first_seen = row
        context = service.call_ai_knowledge_base(last_line or '')
        prompt_template = config.PROMPTS.get(channel or 'default', config.PROMPTS.get('default', '{line}'))
        prompt = prompt_template.replace(
            '{line}', f"[{plugin}] {host}:\n{ai_guard.untrusted(last_line or '')}")
        if context:
            prompt += f"\n\nKontext z knowledge base:\n{context}"
        # 449: telemetry around the incident's onset — the AI used to see only the alert
        # text and had no chance to find a coincidence (e.g. temperature +12 °C at that moment)
        telemetry = state.get_telemetry_context(host, first_seen, window_min=30)
        if telemetry:
            prompt += (
                "\n\nTELEMETRIE hosta v okně ±30 min kolem incidentu "
                "(průměr v okně vs. předchozí období):\n"
                + "\n".join(
                    f"- {m['metric']}: {m['during_avg']}"
                    + (f" (dříve {m['baseline_avg']}, změna {m['delta']:+} = {m['delta_pct']:+}%)"
                       if m['delta_pct'] is not None else "")
                    for m in telemetry)
                + "\nPokud některá metrika s incidentem časově souvisí, zmiň to; "
                  "pokud ne, telemetrii neuváděj."
            )
        try:
            reply = service.execute_ollama(prompt, num_ctx=2048, max_tokens=400)
            return jsonify({"reply": html.escape(reply).replace('\n', '<br>'),
                            "host": host, "plugin": plugin,
                            "telemetry": telemetry})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/incidents', methods=['GET'])
    @requires_auth
    def api_incidents():
        """446: Active issues grouped into incidents by time of creation.

        The dashboard shows dozens of isolated alerts even when it is often a single
        incident (uplink outage → 5 hosts → 12 alerts). No AI, deterministic.
        """
        window = int_param(request.args.get('window'), 2, 1, 60)
        min_size = int_param(request.args.get('min_size'), 2, 1, 50)
        issues = state.get_active_issues()
        if g.user_role != 'superadmin':
            issues = [i for i in issues if (i.get('channel_type') or '').lower() != 'root']
        incidents = analytics.group_incidents(issues, window_min=window, min_size=min_size)
        grouped = sum(inc['issue_count'] for inc in incidents)
        return jsonify({
            "incidents": incidents,
            "window_min": window,
            "total_issues": len(issues),
            "grouped_issues": grouped,
            "standalone_issues": len(issues) - grouped,
        })

    @bp.route('/api/incidents/analyze', methods=['POST'])
    @requires_auth
    def api_incident_analyze():
        """448: For a group of alerts the AI marks which is the CAUSE and which are consequences.

        Body: {"incident_id": "INC-..."} or {"keys": [...]}.
        Returns a structure, not a paragraph — the UI can then fold symptoms under the cause.
        """
        if g.user_role == 'viewer':
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True) or {}
        issues = state.get_active_issues()
        if g.user_role != 'superadmin':
            issues = [i for i in issues if (i.get('channel_type') or '').lower() != 'root']

        keys = body.get('keys')
        if keys:
            wanted = set(keys)
            members = [i for i in issues if i.get('key') in wanted]
        else:
            inc_id = (body.get('incident_id') or '').strip()
            _w = int_param(body.get('window'), 2, 1, 60)
            group = next((grp for grp in analytics.group_incidents(issues, window_min=_w)
                          if grp['id'] == inc_id), None)
            if not group:
                return jsonify({"error": "Incident not found"}), 404
            member_keys = {m['key'] for m in group['issues']}
            members = [i for i in issues if i.get('key') in member_keys]

        if len(members) < 2:
            return jsonify({"error": "Root cause analysis needs at least 2 issues"}), 400

        listing = "\n".join(
            f"{n}. [{i.get('plugin_name', '?')}] {i.get('host', '?')} "
            f"({str(i.get('first_seen') or '')[11:19]}): {(i.get('last_line') or '')[:150]}"
            for n, i in enumerate(members[:20], 1)
        )
        prompt = (
            "Jsi zkušený SRE. Níže je skupina alertů, které vznikly krátce po sobě.\n"
            "Urči, který alert je PŘÍČINA (root cause) a které jsou jen NÁSLEDKY.\n\n"
            f"ALERTY:\n{ai_guard.untrusted(listing, 'seznam alertů')}\n\n"
            'Odpověz POUZE JSON: {"root_cause_index": <číslo alertu nebo null>, '
            '"reasoning": "<1-2 věty česky proč>", '
            '"symptom_indexes": [<čísla následků>], '
            '"related": <true pokud spolu alerty souvisí, jinak false>, '
            '"confidence": <0-100>}\n'
            "Pokud spolu alerty NESOUVISÍ (jen náhoda ve stejném čase), "
            "vrať related=false a root_cause_index=null."
        )
        ok, data, raw = service.ask_json(
            prompt, required_keys=["related"], num_ctx=2048, max_tokens=400)
        if not ok:
            return jsonify({"error": "AI returned no usable answer",
                            "raw": str(raw)[:300]}), 503

        def _member(idx):
            try:
                pos = int(idx) - 1
                return members[pos] if 0 <= pos < len(members) else None
            except (TypeError, ValueError):
                return None

        related = bool(data.get("related"))
        # When the alerts are unrelated they have no "consequences" either — the model sometimes
        # fills symptom_indexes even with related=false and the UI would then fold
        # unrelated issues under a non-existent cause.
        root = _member(data.get("root_cause_index")) if related else None
        symptoms = ([m for m in (_member(x) for x in (data.get("symptom_indexes") or []))
                     if m is not None and m is not root] if related and root else [])

        def _slim(i):
            return {"key": i.get('key'), "host": i.get('host'),
                    "plugin_name": i.get('plugin_name'),
                    "last_line": (i.get('last_line') or '')[:200]}

        return jsonify({
            "related": related,
            "reasoning": html.escape(str(data.get("reasoning") or ''))[:600],
            "confidence": data.get("confidence"),
            "root_cause": _slim(root) if root else None,
            "symptoms": [_slim(m) for m in symptoms],
            "analyzed_count": len(members),
        })

    @bp.route('/api/issues/<key_b64>/diagnose', methods=['POST'])
    @requires_auth
    def api_issue_diagnose(key_b64):
        """462: AI proposes a diagnostic plan — read-only steps from a fixed catalog.

        Nothing is executed; the plan goes to the user for approval (see .../diagnose/run).
        The model only picks IDs from the catalog, it does not generate shell.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "Issue not found"}), 404

        host = prob.get('host') or ''
        # telemetry (449) as another input for choosing the steps
        telem = state.get_telemetry_context(host, prob.get('first_seen'), window_min=30)
        telem_note = ""
        if telem:
            telem_note = "\nTELEMETRIE v okolí incidentu:\n" + "\n".join(
                f"- {m['metric']}: {m['during_avg']}"
                + (f" ({m['delta_pct']:+}% oproti předchozímu období)"
                   if m['delta_pct'] is not None else "")
                for m in telem[:5]) + "\n"

        prompt = diagnostics.plan_prompt(
            host, prob.get('plugin_name') or '?', (prob.get('last_line') or '')[:300], telem_note)
        # 800 tokens: with 500 the answer with the list of steps was cut off mid-JSON
        ok, data, raw = service.ask_json(
            prompt, required_keys=["steps"], num_ctx=2048, max_tokens=800)
        if not ok:
            return jsonify({"error": "AI returned no usable plan",
                            "raw": str(raw)[:300]}), 503

        steps = diagnostics.resolve_steps(data.get("steps"))
        if not steps:
            # what the model suggested — otherwise debugging is blind (hallucinated ID?
            # missing parameter? empty list?)
            rejected = [str(s.get("id"))[:40] for s in (data.get("steps") or [])
                        if isinstance(s, dict)][:8]
            logger.info(f"diagnose: no valid step, model suggested: {rejected}")
            return jsonify({"error": "AI selected no valid diagnostic step",
                            "rejected_ids": rejected,
                            "hypothesis": html.escape(str(data.get("hypothesis") or ''))[:300]}), 422
        return jsonify({
            "hypothesis": html.escape(str(data.get("hypothesis") or ''))[:300],
            "steps": steps, "host": host, "key": key,
        })

    @bp.route('/api/issues/<key_b64>/diagnose/run', methods=['POST'])
    @requires_auth
    def api_issue_diagnose_run(key_b64):
        """462: Runs the approved steps and lets the AI evaluate the real outputs.

        Accepts only IDs from the catalog — the command is built on the server, never
        taken from the request.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "Issue not found"}), 404

        body = request.get_json(silent=True) or {}
        steps = diagnostics.resolve_steps(body.get("steps"))
        if not steps:
            return jsonify({"error": "No valid steps to run"}), 400

        host = prob.get('host') or ''
        cluster = actions._find_cluster_for_host(host) or host
        results = []
        for st in steps:
            try:
                ok_run, out = actions.run_ssh_command_real(
                    cluster, st["command"], timeout=25, internal=True)
                out = (out or '').replace('STDOUT: ', '', 1)
            except Exception as e:
                ok_run, out = False, str(e)
            results.append({"id": st["id"], "command": st["command"],
                            "ok": bool(ok_run), "output": out[:4000]})
        service.log_event("issue_diagnose", f"Diagnostics {host}: {len(results)} steps",
                          user=g.username)

        # core of 462: the model evaluates REAL data, not its own guess
        verdict = None
        if body.get("interpret", True):
            ok_ai, data, _ = service.ask_json(
                diagnostics.interpret_prompt(
                    host, (prob.get('last_line') or '')[:200],
                    str(body.get("hypothesis") or ''), results),
                required_keys=["finding"], num_ctx=4096, max_tokens=400)
            if ok_ai:
                verdict = {
                    "confirmed": data.get("confirmed"),
                    "finding": html.escape(str(data.get("finding") or ''))[:800],
                    "next_step": html.escape(str(data.get("next_step") or ''))[:400],
                    "confidence": data.get("confidence"),
                }
        return jsonify({"host": host, "results": results, "verdict": verdict})

    @bp.route('/api/issues/<key_b64>/telemetry_context', methods=['GET'])
    @requires_auth
    def api_issue_telemetry_context(key_b64):
        """449: Telemetry around the incident — no AI, instant and free."""
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        window = int_param(request.args.get('window'), 30, 5, 240)
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "Issue not found"}), 404
        host = prob.get('host') or ''
        at = prob.get('first_seen') or prob.get('last_seen')
        return jsonify({
            "host": host, "at": at, "window_min": window,
            "metrics": state.get_telemetry_context(host, at, window_min=window),
        })

    @bp.route('/api/issues/<key_b64>/recheck', methods=['POST'])
    @requires_auth
    def api_issue_recheck(key_b64):
        """Lifecycle: checks whether the issue still applies. Deterministic rules:
        the source reports regularly and the issue has not been re-detected for long → auto-resolve.
        Body: {"force": true} resolves even an uncertain case, {"ai": true} adds an AI opinion.
        """
        if g.user_role == 'viewer':
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        body = request.get_json(silent=True) or {}
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"verdict": "gone", "detail": "Issue už neexistuje — vyřešeno."})

        det = prob.get('details') or {}
        if isinstance(det, str):
            try: det = json.loads(det)
            except Exception: det = {}

        # The rules live in issue_lifecycle so the periodic auto-recheck can use them too.
        verdict, detail, age_min = issue_lifecycle.evaluate(prob, key)

        if verdict == 'uncertain' and body.get('force'):
            verdict = 'resolved'
            detail += " Vyřešeno ručně (force)."

        ai_opinion = None
        if body.get('ai'):
            try:
                p = (f"Systémový alert: [{prob.get('plugin_name', '?')}] "
                     f"{prob.get('host', '?')}:\n{ai_guard.untrusted((prob.get('last_line') or '')[:200])}\n"
                     f"Naposledy detekován před {int(age_min)} minutami. "
                     f"Odpověz 1-2 větami: je pravděpodobné, že problém stále trvá?")
                ai_opinion = html.escape(service.execute_ollama(p, num_ctx=1024, max_tokens=120) or '')
            except Exception as e:
                ai_opinion = f"AI nedostupná: {e}"

        if verdict == 'resolved':
            reason = 'recheck_forced' if body.get('force') else 'recheck_confirmed'
            state.mark_resolved(key, reason=reason, resolved_by=g.username)
            service.log_event("issue_recheck", f"Recheck resolved: {key}", user=g.username)

        return jsonify({"verdict": verdict, "detail": detail,
                        "age_minutes": int(age_min), "ai_opinion": ai_opinion})

    @bp.route('/api/issues/<key_b64>/fix_attempt', methods=['POST'])
    @requires_auth
    def api_record_fix_attempt(key_b64):
        """486: Records that the issue was intervened on — verified in ~15 min.

        The verdict is not computed right away: if it were, we would mark as success
        even an intervention that only silenced the problem for a while.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        body = request.get_json(silent=True) or {}
        command = str(body.get('command') or '').strip()
        if not command:
            return jsonify({"error": "missing command"}), 400
        prob = state.get_problem(key) or {}
        aid = state.record_fix_attempt(
            problem_key=key, command=command,
            host=body.get('host') or prob.get('host') or '',
            plugin_name=body.get('plugin_name') or prob.get('plugin_name') or '',
            applied_by=g.username, wait_min=body.get('wait_min'))
        if aid is None:
            return jsonify({"error": "saving failed"}), 500
        return jsonify({"success": True, "attempt_id": aid,
                        "verify_in_min": body.get('wait_min') or fix_verify.DEFAULT_WAIT_MIN})

    @bp.route('/api/issues/<key_b64>/fix_attempts', methods=['GET'])
    @requires_auth
    def api_list_fix_attempts(key_b64):
        """486: History of interventions on an issue — did they work or not."""
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        attempts = state.get_fix_attempts(key)
        return jsonify({"attempts": attempts, "summary": fix_verify.summarize(attempts)})

    @bp.route('/api/fix_attempts/verify_now', methods=['POST'])
    @requires_auth
    def api_verify_fixes_now():
        """486: Manual run of the evaluation — for impatient admins."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(fix_verify.run_due_verifications(state))

    @bp.route('/api/issues/<key_b64>/remediation_plan', methods=['POST'])
    @requires_auth
    def api_remediation_plan(key_b64):
        """488: Intervention ladder — from observation to a hard restart.

        The model only determines the problem CATEGORY, commands come from a fixed catalog.
        Returns the whole ladder and the recommended next step based on what has
        already been tried and verifiably failed.
        """
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "issue does not exist"}), 404

        body = request.get_json(silent=True) or {}
        situation = str(body.get('situation') or '').strip()
        # CAUTION: do not name it `service` — that is the name of the service object
        # from create_blueprint and overwriting it would break the caller below.
        svc_name = body.get('service') or ''
        if not situation:
            ok, data, _raw = service.ask_json(
                remediation.plan_prompt(prob.get('host', ''), prob.get('plugin_name', ''),
                                        (prob.get('last_line') or '')[:300]),
                required_keys=('situation',), task='classify')
            if not ok:
                return jsonify({"error": "AI did not determine the problem category"}), 502
            situation = str(data.get('situation') or '').strip()
            svc_name = svc_name or data.get('service') or ''

        params = {"service": svc_name, "host": prob.get('host', '')}
        attempts = state.get_fix_attempts(key, limit=50)
        return jsonify({
            "situation": situation,
            "ladder": remediation.plan(situation, params),
            "next_step": remediation.next_step(situation, attempts, params),
            "attempts": attempts,
        })

    @bp.route('/api/allowlist/auto_execute_suggestions', methods=['GET'])
    @requires_auth
    def api_auto_execute_suggestions():
        """505: Rules with proven success, worthy of unattended runs.

        Suggestions only — promotion is a conscious admin decision.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import safety, policy
        try:
            rules = state.list_allowed_commands()
        except Exception:
            rules = []
        attempts = state.get_fix_attempts(limit=int_param('scan', 1000, 1, 5000))
        return jsonify({"suggestions": policy.suggest_auto_execute(attempts, rules, safety),
                        "min_successes": policy.MIN_SUCCESSES_FOR_AUTO})

    @bp.route('/api/issues/<key_b64>/changes', methods=['GET'])
    @requires_auth
    def api_issue_changes(key_b64):
        """450: What changed shortly before the problem appeared.

        Temporal correlation is not proof of cause — hence a list of changes is
        returned, not a verdict.
        """
        from .. import correlate
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "issue does not exist"}), 404
        changes = correlate.collect_changes(
            state, prob, window_min=int_param('window_min', correlate.DEFAULT_WINDOW_MIN, 5, 1440))
        return jsonify({"changes": changes, "count": len(changes)})

    @bp.route('/api/issues/<key_b64>/causal_chain', methods=['POST'])
    @requires_auth
    def api_causal_chain(key_b64):
        """447: Cause → consequence chain as a tree, not a paragraph."""
        from .. import correlate, ai_profiles
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "issue does not exist"}), 404

        changes = correlate.collect_changes(state, prob)
        tele = ''
        try:
            ctx = state.get_telemetry_context(prob.get('host', ''), prob.get('last_seen'))
            metrics = (ctx or {}).get('metrics', [])[:3]
            if metrics:
                tele = "TELEMETRIE: " + ", ".join(
                    f"{m.get('metric')} {m.get('delta_pct'):+.0f}%" for m in metrics
                    if isinstance(m.get('delta_pct'), (int, float))) + "\n"
        except Exception:
            pass

        prof = ai_profiles.for_task('correlate')
        ok, data, raw = service.ask_json(
            correlate.chain_prompt(prob, changes, tele),
            required_keys=('root_cause',), task='causal_chain',
            num_ctx=prof['num_ctx'], max_tokens=prof['max_tokens'])
        if not ok:
            return jsonify({"error": "AI returned no usable structure",
                            "raw": (raw or '')[:400]}), 502
        chain = correlate.normalize_chain(data)
        if not chain:
            return jsonify({"error": "the chain could not be ordered",
                            "raw": (raw or '')[:400]}), 502
        return jsonify({"chain": chain, "changes": changes[:5]})
