"""Issue routes: dependency graph, analytics, AI exports, patterns, playbooks."""
import base64
import logging
from flask import request, jsonify, g, Response
from ..auth import requires_auth, int_param
from .. import (state, config, actions, fix_verify)

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    def _dependency_graph(hosts=None):
        """451: Inferred dependencies. There is no CDP/LLDP data, so they are inferred
        from a shared kernel (LXC) and from concurrent outages."""
        from .. import dependencies as dp, infra_audit as ia
        facts = {}
        for host in (hosts or []):
            try:
                out = {}
                for name in ('kernel', 'os'):
                    ok, res = actions.run_ssh_command_real(
                        host, ia.AUDIT_COMMANDS[name], timeout=15, internal=True)
                    if ok:
                        out[name] = res.replace('STDOUT: ', '').strip()
                if out:
                    facts[host] = out
            except Exception as e:
                logger.debug(f"451: {host}: {e}")
        return dp.build_graph(
            kernel_links=dp.infer_from_kernel(facts),
            cofailure_links=dp.infer_from_cofailure(
                state.get_issue_history_rows(days=90))), facts

    @bp.route('/api/analytics/dependencies', methods=['GET'])
    @requires_auth
    def api_dependencies():
        """451: Inferred links between machines — with source and confidence.

        An inferred dependency is NOT a fact; each one shows where it comes from.
        """
        from .. import dependencies as dp
        hosts = [h for h in (request.args.get('hosts') or '').split(',') if h.strip()]
        graph, facts = _dependency_graph(hosts)
        return jsonify({"graph": graph, "polled": list(facts),
                        "cofailure": dp.infer_from_cofailure(
                            state.get_issue_history_rows(days=90))[:20]})

    @bp.route('/api/hosts/<host>/blast_radius', methods=['GET'])
    @requires_auth
    def api_blast_radius(host):
        """458/504: Who the problem will hit and what goes down on shutdown."""
        from .. import dependencies as dp
        hosts = [h for h in (request.args.get('hosts') or '').split(',') if h.strip()]
        graph, _ = _dependency_graph(hosts)
        return jsonify({
            "blast_radius": dp.blast_radius(host, graph),
            "shutdown": dp.simulate_shutdown(host, graph, agents=state.get_all_agents()),
        })

    @bp.route('/api/analytics/config_drift', methods=['GET'])
    @requires_auth
    def api_config_drift():
        """472: Machines that diverged from the majority.

        Collected via a fixed catalog of read-only commands. The majority is not the
        same as correctness — it reports "differs", not "is wrong".
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import infra_audit as ia
        hosts = [h for h in (request.args.get('hosts') or '').split(',') if h.strip()]
        if not hosts:
            hosts = sorted({a.get('hostname') for a in (state.get_all_agents() or [])
                            if a.get('hostname') and a.get('status') == 'ONLINE'})[:12]
        facts = {}
        for host in hosts:
            got = {}
            for name, cmd in ia.AUDIT_COMMANDS.items():
                try:
                    ok, out = actions.run_ssh_command_real(host, cmd, timeout=15, internal=True)
                except Exception as e:
                    logger.debug(f"472: {host}/{name}: {e}")
                    continue
                if ok:
                    got[name] = out.replace('STDOUT: ', '').strip()
            if got:
                facts[host] = got
        return jsonify({"hosts_polled": list(facts),
                        "drift": ia.detect_drift(facts),
                        "unit_gaps": ia.diff_unit_lists(facts)})

    @bp.route('/api/analytics/docs_check', methods=['POST'])
    @requires_auth
    def api_docs_check():
        """485: What the documentation claims and what no longer holds.

        An outdated runbook is more dangerous than none — people follow it
        in a crisis, when there is no time to verify.
        """
        from .. import infra_audit as ia
        text = str((request.get_json(silent=True) or {}).get('text') or '')
        if not text.strip():
            return jsonify({"error": "missing text"}), 400
        hosts = {a.get('hostname') for a in (state.get_all_agents() or []) if a.get('hostname')}
        hosts |= {i.get('host') for i in (state.get_active_issues() or []) if i.get('host')}
        return jsonify({"findings": ia.check_docs_against_reality(text, sorted(h for h in hosts if h))})

    @bp.route('/api/issues/<key_b64>/runbook', methods=['GET'])
    @requires_auth
    def api_issue_runbook(key_b64):
        """494/496: Runbook from an incident with a verified solution + prevention.

        Without a verified solution no runbook is generated — instructions copied from
        a wrong fix are worse than none.
        """
        from .. import knowledge as kn, incident_analysis as ia, correlate
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key) or {}
        attempts = state.get_fix_attempts(key, limit=50)
        changes = []
        try:
            changes = correlate.collect_changes(state, prob) if prob else []
        except Exception:
            pass
        rb = kn.build_runbook(prob, attempts,
                              timeline=ia.build_timeline(prob, changes, attempts),
                              changes=changes)
        return jsonify({
            "runbook": rb,
            "markdown": kn.runbook_markdown(rb),
            "prevention": kn.suggest_prevention(prob, prob.get('recurring_count') or 1),
            "note": None if rb else "Chybí ověřené řešení — runbook se negeneruje.",
        })

    @bp.route('/api/ai/training_export', methods=['GET'])
    @requires_auth
    def api_training_export():
        """534: Pairs (incident → verified solution) for fine-tuning."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import knowledge as kn
        pairs = kn.export_training_pairs(
            state.get_issue_history_rows(days=int_param('days', 180, 1, 365)),
            state.get_fix_attempts(limit=2000))
        if request.args.get('format') == 'jsonl':
            return Response(kn.training_jsonl(pairs), mimetype='application/x-ndjson')
        return jsonify({"pairs": pairs, "count": len(pairs),
                        "note": "Jen ověřená řešení — neověřená by naučila model dnešní chyby."})

    @bp.route('/api/ai/kb/export', methods=['GET'])
    @requires_auth
    def api_kb_export():
        """542: Learned KB for transfer to another instance."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import knowledge as kn
        from ..rag import rag_system
        return jsonify(kn.export_kb(getattr(rag_system, 'kb_chunks', []),
                                    source=getattr(config, 'INSTANCE_NAME', 'sentinel')))

    @bp.route('/api/ai/kb/import', methods=['POST'])
    @requires_auth
    def api_kb_import():
        """542: Import of a foreign KB — both format and checksum are verified.

        A foreign KB is untrusted input: a damaged file would poison the knowledge
        base the model then answers from.
        """
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden — superadmin only"}), 403
        from .. import knowledge as kn
        from ..rag import rag_system
        result = kn.import_kb(request.get_json(silent=True),
                              existing=getattr(rag_system, 'kb_chunks', []))
        if not result.get('ok'):
            return jsonify(result), 400
        if request.args.get('apply') == '1':
            added = sum(1 for c in result.get('chunks', [])
                        if rag_system.add_learned_chunk(c, source='import'))
            result['applied'] = added
        return jsonify(result)

    @bp.route('/api/analytics/baseline', methods=['GET'])
    @requires_auth
    def api_baseline():
        """469/470/476/481: host baseline, seasonality, decoupled metrics, quiet spots."""
        from .. import baseline as bl
        series = state.get_metric_series(hours=int_param('hours', 336, 1, 720))
        issues = state.get_active_issues() or []
        agents = state.get_all_agents() or []
        # Hosts from all sources — beyond them we know of no machine
        known = {a.get('hostname') for a in agents if a.get('hostname')}
        known |= {i.get('host') for i in issues if i.get('host')}
        known |= {n.split('.')[1] for n in series if '.' in n}
        tele_hosts = {n.split('.')[1] for n in series if '.' in n}
        # Seasonality is computed from HISTORY, not from active issues: those are
        # fresh by definition, so every run would show a "peak" in the last
        # days — a pattern that says nothing about the schedule.
        history = state.get_issue_history_rows(days=int_param('season_days', 90, 7, 365))
        return jsonify({
            "seasonality": bl.seasonal_profile(history),
            "relation_anomalies": bl.relation_anomalies(series),
            "missing_monitoring": bl.missing_monitoring(
                sorted(h for h in known if h), agents, issues, tele_hosts),
            "analyzed_metrics": len(series),
        })

    @bp.route('/api/hosts/<host>/profile', methods=['GET'])
    @requires_auth
    def api_host_profile(host):
        """469: What a normal day looks like on THIS machine.

        An absolute threshold fits only some machines; a profile from its own history
        recognizes that a machine normally runs at 45 and 60 is a problem for it.
        """
        from .. import baseline as bl
        series = state.get_metric_series(hours=int_param('hours', 336, 1, 720))
        own = {k: v for k, v in series.items() if f'.{host}' in k or k.endswith(host)}
        return jsonify({"profile": bl.build_host_profile(host, own)})

    @bp.route('/api/analytics/work_queue', methods=['GET'])
    @requires_auth
    def api_work_queue():
        """502/497/500: queue by impact × confidence + what can be handled in bulk."""
        from .. import remediation_plan as rp, playbooks
        issues = state.get_active_issues() or []
        try:
            books = playbooks.derive(state.get_issue_history_rows(days=90),
                                     ssh_log=state.get_ssh_execute_log(),
                                     actions=state.list_actions(limit=500))
        except Exception:
            books = []
        ranked = rp.prioritize(issues, playbooks=books)
        physical = [{"key": i.get('key'), "host": i.get('host'),
                     **rp.needs_physical_intervention(i.get('last_line'))}
                    for i in issues if rp.needs_physical_intervention(i.get('last_line'))['physical']]
        return jsonify({"queue": ranked[:int_param('limit', 30, 1, 200)],
                        "batchable": rp.group_for_batch(issues),
                        "needs_physical": physical})

    @bp.route('/api/actions/plan_context', methods=['POST'])
    @requires_auth
    def api_action_plan_context():
        """489/491/492/498/503: what we know about an intervention before someone runs it."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import remediation_plan as rp, safety
        body = request.get_json(silent=True) or {}
        cmd = str(body.get('command') or '').strip()
        if not cmd:
            return jsonify({"error": "missing command"}), 400
        base, _ = safety.classify(cmd)
        recent = [{"command": a.get('command'), "at": a.get('executed_at')}
                  for a in (state.list_actions(limit=100) or [])
                  if a.get('status') == 'executed']
        return jsonify({
            "rollback": rp.rollback_for(cmd),
            "risk": rp.contextual_risk(cmd, base_score=base,
                                       dependents=int(body.get('dependents') or 0)),
            "dry_run": rp.dry_run_for(cmd),
            "window": rp.in_maintenance_window(severity=body.get('severity') or ''),
            "conflicts": rp.conflicts_with(cmd, recent),
        })

    @bp.route('/api/analytics/incident_patterns', methods=['GET'])
    @requires_auth
    def api_incident_patterns():
        """453/456/459: common denominator, systemic problems, cascades."""
        from .. import incident_analysis as ia
        issues = state.get_active_issues() or []
        hosts = [a.get('hostname') for a in (state.get_all_agents() or [])]
        return jsonify({
            "common": ia.common_denominator(issues),
            "cross_host": ia.cross_host_pattern(issues, known_hosts=hosts),
            "cascades": ia.detect_cascade(issues),
            "analyzed": len(issues),
        })

    @bp.route('/api/issues/<key_b64>/incident_timeline', methods=['GET'])
    @requires_auth
    def api_issue_incident_timeline(key_b64):
        """454: Chronology from ALL sources — today assembled by hand from four screens.

        Its own route next to the older /timeline: that one returns only issue events
        from `state` and the UI uses it. Merging them would silently change the shape
        of a response something depends on.
        """
        from .. import incident_analysis as ia, correlate
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "issue does not exist"}), 404
        return jsonify({"timeline": ia.build_timeline(
            prob, changes=correlate.collect_changes(state, prob),
            attempts=state.get_fix_attempts(key, limit=50))})

    @bp.route('/api/issues/<key_b64>/hypotheses', methods=['POST'])
    @requires_auth
    def api_issue_hypotheses(key_b64):
        """461: Several hypotheses with probabilities instead of one seemingly certain answer."""
        from .. import incident_analysis as ia, correlate, ai_profiles
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        prob = state.get_problem(key)
        if not prob:
            return jsonify({"error": "issue does not exist"}), 404
        facts = ''
        try:
            facts = correlate.changes_note(correlate.collect_changes(state, prob), limit=3)
        except Exception:
            pass
        p = ai_profiles.for_task('correlate')
        ok, data, raw = service.ask_json(
            ia.hypotheses_prompt(prob, facts), required_keys=('hypotheses',),
            task='hypotheses', num_ctx=p['num_ctx'], max_tokens=p['max_tokens'])
        if not ok:
            return jsonify({"error": "AI returned no hypotheses", "raw": (raw or '')[:300]}), 502
        return jsonify({"hypotheses": ia.normalize_hypotheses(data)})

    @bp.route('/api/predictions/capacity_context', methods=['GET'])
    @requires_auth
    def api_capacity_context():
        """471: Adds to "when does it run out" what is most likely driving the growth."""
        from .. import trend_detect, foresight, ai_profiles
        series = state.get_metric_series(hours=int_param('hours', 168, 1, 720))
        items = foresight.build_capacity_items(
            trend_detect.detect_degradation(series),
            limit=float(int_param('limit', 100, 1, 1000000)))
        if not items:
            return jsonify({"items": [], "insight": None,
                            "message": "Žádná metrika neroste průkazně."})
        insight = None
        if request.args.get('ai') == '1':
            prof = ai_profiles.for_task('correlate')
            ok, data, _ = service.ask_json(
                foresight.capacity_prompt(items), required_keys=('likely_cause',),
                num_ctx=prof['num_ctx'], max_tokens=prof['max_tokens'])
            insight = data if ok else None
        return jsonify({"items": items, "insight": insight})

    @bp.route('/api/analytics/health_forecast', methods=['GET'])
    @requires_auth
    def api_health_forecast():
        """474: Weekly overview — what is likely to break next."""
        from .. import trend_detect, foresight, ai_profiles
        snapshot = foresight.build_snapshot(state, trend_detect)
        outlook = None
        if request.args.get('ai', '1') == '1':
            prof = ai_profiles.for_task('summarize')
            ok, data, _ = service.ask_json(
                foresight.health_prompt(snapshot), required_keys=('focus',),
                num_ctx=prof['num_ctx'], max_tokens=prof['max_tokens'])
            outlook = data if ok else None
        return jsonify({"snapshot": snapshot, "outlook": outlook})

    @bp.route('/api/patterns/unmatched', methods=['GET'])
    @requires_auth
    def api_unmatched_lines():
        """466: Lines that look like a problem but nobody caught."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import unmatched
        return jsonify({"samples": unmatched.top(int_param('limit', 20, 1, 200)),
                        "stats": unmatched.stats()})

    @bp.route('/api/patterns/unmatched/suggest', methods=['POST'])
    @requires_auth
    def api_unmatched_suggest():
        """466: Lets the AI suggest a pattern for uncaught lines.

        Suggestions are NOT ACTIVATED — a bad pattern either floods the system with noise
        or silently overrides a detector that worked. Overly generic regexes are
        additionally marked as rejected.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import unmatched, ai_profiles
        items = unmatched.top(15)
        if not items:
            return jsonify({"suggestions": [], "message": "Žádné nezachycené řádky."})
        prof = ai_profiles.for_task('analyze')
        ok, data, raw = service.ask_json(
            unmatched.suggest_prompt(items), expect='array',
            num_ctx=prof['num_ctx'], max_tokens=prof['max_tokens'])
        if not ok or not isinstance(data, list):
            return jsonify({"suggestions": [], "message": "AI nevrátila použitelný JSON",
                            "raw": (raw or '')[:300]}), 502
        return jsonify({"suggestions": unmatched.validate_suggestions(data, items),
                        "based_on": len(items)})

    @bp.route('/api/analytics/playbooks', methods=['GET'])
    @requires_auth
    def api_playbooks():
        """493: Procedures derived from manual interventions after which the problem went away.

        Suggestions for a human — nothing runs on its own.
        """
        from .. import playbooks
        history = state.get_issue_history_rows(days=int_param('days', 90, 1, 365))
        try:
            ssh_log = state.get_ssh_execute_log(limit=1000)
        except Exception:
            ssh_log = []
        books = playbooks.derive(
            history, ssh_log=ssh_log, actions=state.list_actions(limit=500),
            min_evidence=int_param('min_evidence', playbooks.MIN_EVIDENCE, 1, 20))
        return jsonify({"playbooks": books, "count": len(books),
                        "analyzed_issues": len(history)})

    @bp.route('/api/ai/evals/from_incidents', methods=['GET'])
    @requires_auth
    def api_evals_from_incidents():
        """529: Tests generated from incidents with a verified fix."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import ai_evals
        cases = ai_evals.generate_from_incidents(
            state.get_fix_attempts(limit=1000),
            state.get_issue_history_rows(days=int_param('days', 90, 1, 365)))
        return jsonify({"cases": cases, "count": len(cases),
                        "note": ("Vzniká jen z incidentů s ověřenou opravou (486). "
                                 "Bez nich nevznikne nic — test bez známé správné "
                                 "odpovědi neměří kvalitu.")})

    @bp.route('/api/analytics/degradation', methods=['GET'])
    @requires_auth
    def api_degradation():
        """467: Metrics that demonstrably grow but have not crossed the threshold yet."""
        from .. import trend_detect
        series = state.get_metric_series(hours=int_param('hours', 24, 1, 720))
        items = trend_detect.detect_degradation(
            series, min_growth_pct=float(int_param('min_growth', 15, 1, 1000)))
        return jsonify({"degrading": items,
                        "described": [trend_detect.describe_degradation(i) for i in items[:10]],
                        "analyzed_metrics": len(series)})

    @bp.route('/api/analytics/missing_signals', methods=['GET'])
    @requires_auth
    def api_missing_signals():
        """468: Metrics that stopped arriving.

        Silence after a collection outage looks the same as silence after a problem
        was resolved — this tells them apart.
        """
        from .. import trend_detect
        series = state.get_metric_series(hours=int_param('hours', 24, 1, 720))
        items = trend_detect.detect_missing(series)
        return jsonify({"missing": items,
                        "described": [trend_detect.describe_missing(i) for i in items[:10]],
                        "analyzed_metrics": len(series)})

    @bp.route('/api/analytics/false_alarms', methods=['GET'])
    @requires_auth
    def api_false_alarms():
        """480: Alerts that repeatedly resolve themselves — candidates for a delay.

        Computed from history, not by a model: "how many times did it resolve itself" is
        a question for SQL. Nothing is silenced automatically, these are only suggestions.
        """
        from .. import alert_quality
        rows = state.get_issue_history_rows(days=int_param('days', 30, 1, 365))
        # Keys someone intervened on drop out of the suggestions — someone
        # considered them a real problem.
        try:
            touched = {a.get('problem_key') for a in state.get_fix_attempts(limit=2000)}
        except Exception:
            touched = set()
        cands = alert_quality.analyze(
            rows, touched_keys=touched,
            min_occurrences=int_param('min_occurrences', alert_quality.MIN_OCCURRENCES, 2, 1000))
        return jsonify({"candidates": cands[:int_param('limit', 50, 1, 500)],
                        "summary": alert_quality.summarize(cands),
                        "analyzed_rows": len(rows)})

    @bp.route('/api/fix_attempts/stats', methods=['GET'])
    @requires_auth
    def api_fix_attempt_stats():
        """486: How many interventions actually worked."""
        attempts = state.get_fix_attempts(limit=int_param('limit', 200, 1, 1000))
        return jsonify({"summary": fix_verify.summarize(attempts),
                        "recent": attempts[:25]})
