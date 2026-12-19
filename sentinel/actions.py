import re
import subprocess
import json
from . import state
from . import utils
from . import config
from . import safety


def _pre_validate_ssh_command(command: str) -> bool:
    """244: Validates an SSH command against the DB allowlist before sending. Returns False if not allowed."""
    try:
        allowed = state.list_allowed_commands()
        if not allowed:
            return False  # Empty allowlist = nothing (same as the SSH window); everything used to be allowed
        # Delegate to state.check_command_allowed — single source of truth.
        # The key 'command' used to be read here, but rows have 'pattern' → the pattern
        # was always empty, the loop skipped everything and the function returned False,
        # so EVERY legitimate SSH command ended with [BLOCKED-244]. On top of that
        # `cmd.startswith(pattern.rstrip('*'))` let 'systemctl restart x && evil' through.
        return state.check_command_allowed(command) is not None
    except Exception:
        return False  # On a DB error, unverified = do not allow

# Built-in type-specific remediation prompts (overridable via config.yaml `prompts:`)
_REMEDIATION_PROMPTS = {
    'systemd': (
        "Linux sysadmin. Node '{node}' reports a failed systemd service.\n"
        "Message: {raw_line}\n"
        "Identify the failed service(s) and propose a restart.\n"
        'Output ONLY valid JSON, no markdown: {"description": "Restart failed service", "command": "systemctl restart <name.service>"}'
    ),
    'zfs': (
        "Linux sysadmin. Node '{node}' reports a ZFS pool issue.\n"
        "Message: {raw_line}\n"
        "Propose a safe diagnostic command (zpool status, scrub, or clear).\n"
        'Output ONLY valid JSON, no markdown: {"description": "...", "command": "zpool status"}'
    ),
    'mount': (
        "Linux sysadmin. Node '{node}' reports a mount/filesystem issue.\n"
        "Message: {raw_line}\n"
        "Propose a safe remount or fsck command.\n"
        'Output ONLY valid JSON, no markdown: {"description": "...", "command": "mount -a"}'
    ),
    'update': (
        "Linux sysadmin. Node '{node}' has pending system updates.\n"
        "Message: {raw_line}\n"
        "Propose a safe non-interactive upgrade command.\n"
        'Output ONLY valid JSON, no markdown: {"description": "Apply pending system updates", "command": "apt-get upgrade -y"}'
    ),
}

def _classify_issue(key: str, data: dict):
    """Return issue type ('systemd', 'zfs', 'mount', 'update') or None."""
    plugin = (data.get('plugin_name') or data.get('plugin', '')).lower()
    msg = (data.get('last_line') or data.get('message', '')).lower()

    if key.startswith('SERVICE_FAILED|'):
        return 'systemd'
    if key.startswith('ZFS_ISSUE|'):
        return 'zfs'
    if 'systemd' in plugin or 'agent_systemd' in plugin:
        return 'systemd'
    if 'mount' in plugin or 'mount' in msg or 'storage' in plugin:
        return 'mount'
    if 'update' in plugin or 'upgrade' in plugin or plugin == 'ssh_update_check':
        return 'update'
    return None

def _extract_service_names(key: str, data: dict) -> list:
    """Extract service name(s) from key or message for systemd issues."""
    if key.startswith('SERVICE_FAILED|'):
        parts = key.split('|')
        if len(parts) >= 3 and parts[2].endswith('.service'):
            return [parts[2]]
    msg = data.get('last_line') or data.get('message', '')
    # Format: "Failed units detected: service1.service, service2.service"
    m = re.search(r'Failed units detected:\s*(.+)', msg)
    if m:
        raw = m.group(1)
        services = [s.strip() for s in raw.split(',') if s.strip().endswith('.service')]
        if services:
            return services
    # Fallback: bullet-separated "● service.service"
    return re.findall(r'[●○•]\s*([\w@.\-]+\.service)', msg)

def _create_action_direct(key, cluster, node, command, description, raw_line=""):
    """Create pending action without AI — for deterministic proposals."""
    risk_score, risk_reasons = safety.classify(command)
    action_id = state.create_pending_action(
        key, cluster, node, command, description,
        mode="dry_run", risk_score=risk_score, risk_reasons=risk_reasons,
        raw_line=raw_line
    )
    if action_id:
        preview_cmd, preview_desc = safety.simulate(command)
        state.set_dry_run_output(
            action_id,
            f"[SIMULATION] {preview_desc}\n$ {preview_cmd}" if preview_cmd else f"[SIMULATION] {preview_desc}"
        )
        state.frontend_queue.put_nowait({
            "type": "new_action",
            "text": f"Auto-proposed [{cluster}] {node}: {command}"
        })
        utils.log_message(f"Auto-remediation proposal #{action_id}: {command} on {node}")
    return action_id

def _proposal_makes_sense(key: str, data: dict = None) -> bool:
    """Gate for automatic fix proposals: scope (critical/security vs.
    all) and no proposal for the same issue in the last N hours."""
    if not getattr(config, 'AUTO_REMEDIATION_ENABLED', True):
        return False
    if state.has_recent_action_for_key(key, getattr(config, 'AUTO_REMEDIATION_REPEAT_HOURS', 24)):
        return False
    if getattr(config, 'AUTO_REMEDIATION_SCOPE', 'critical') == 'all':
        return True
    p = data if data and (data.get('channel_type') or data.get('severity')) else (state.get_problem(key) or {})
    ch = str(p.get('channel_type') or '').lower()
    from . import user_notify
    sev = user_notify.derive_severity(ch, p.get('severity'), p.get('status'))
    return sev == 'critical' or ch == 'security'


def maybe_suggest_remediation(key: str, data: dict):
    """Called on new issue — creates a pending action proposal if issue type is actionable."""
    if not _proposal_makes_sense(key, data):
        return

    issue_type = _classify_issue(key, data)
    if not issue_type:
        return

    if state.has_pending_action_for_key(key):
        return  # Already has a pending proposal — skip

    node = data.get('host', 'unknown')
    # Find cluster from infrastructure_mapping; fall back to hostname for direct SSH
    cluster = data.get('cluster', 'UNKNOWN')
    if cluster == 'UNKNOWN':
        cluster = _find_cluster_for_host(node) or node
    raw_line = data.get('last_line') or data.get('message', '')

    if issue_type == 'systemd':
        services = _extract_service_names(key, data)
        if services:
            cmd = 'systemctl restart ' + ' '.join(services)
            desc = f"Restart failed service{'s' if len(services) > 1 else ''}: {', '.join(services)}"
            _create_action_direct(key, cluster, node, cmd, desc, raw_line)
        # else: can't extract service name — skip; AI would just produce a placeholder
    elif issue_type in ('zfs', 'mount', 'update'):
        suggest_remediation(cluster, issue_type, node, raw_line, key, _verified=True)

def _find_cluster_for_host(hostname: str) -> str:
    """Look up cluster name for a hostname in infrastructure_mapping."""
    for m in getattr(config, 'INFRASTRUCTURE_MAPPING', []):
        if hostname in m.get('hosts', []) or m.get('mgmt_node') == hostname:
            return m.get('name', '')
    return ''

def suggest_remediation(cluster, issue_type, node, raw_line, problem_key, _verified=False):
    # Detectors call it directly too (not only maybe_suggest_remediation, which
    # has already evaluated the gate with the issue data — hence _verified).
    if not _verified and not _proposal_makes_sense(problem_key):
        return
    # Type-specific prompt: config override → built-in default → generic
    prompt_key = f"remediation_{issue_type}" if issue_type else None
    if prompt_key and prompt_key in config.PROMPTS:
        template = config.PROMPTS[prompt_key]
    elif issue_type in _REMEDIATION_PROMPTS:
        template = _REMEDIATION_PROMPTS[issue_type]
    else:
        template = config.PROMPTS.get(
            "remediation",
            "Linux sysadmin. Node '{node}' issue: {raw_line}\n"
            'Output ONLY valid JSON: {"description": "...", "command": "..."}'
        )

    prompt = template.replace("{cluster}", str(cluster)) \
                     .replace("{node}", str(node)) \
                     .replace("{raw_line}", str(raw_line))

    context = {
        "source": "remediation_request",
        "cluster": cluster,
        "node": node,
        "problem_key": problem_key,
        "raw_line": raw_line
    }

    state.enqueue_message(prompt, channel="actions", msg_type="ai_request", context=context)

def process_ai_proposal(context, ai_response):
    try:
        # 506: shared robust extraction instead of a local regex
        from .chat_service import ChatService as _CS
        data = _CS.extract_json(ai_response)
        if data is None:
            raise ValueError("AI response contains no valid JSON")
        
        command = data.get("command", "N/A")
        description = data.get("description", "AI Suggested Fix")

        cluster = context["cluster"]
        node = context["node"]
        key = context["problem_key"]
        raw_line = context.get("raw_line", "")

        # Reject unfilled template placeholders like <service_name>
        if re.search(r'<[a-zA-Z_][^>]*>', command):
            utils.log_message(f"AI returned template placeholder, skipping: {command}")
            return

        if command and command != "N/A":
            risk_score, risk_reasons = safety.classify(command)
            action_id = state.create_pending_action(
                key, cluster, node, command, description,
                mode="dry_run",
                risk_score=risk_score,
                risk_reasons=risk_reasons,
                raw_line=raw_line,
            )

            if action_id:
                preview_cmd, preview_desc = safety.simulate(command)
                if preview_cmd:
                    state.set_dry_run_output(
                        action_id,
                        f"[SIMULATION] {preview_desc}\n$ {preview_cmd}",
                    )
                else:
                    state.set_dry_run_output(action_id, f"[SIMULATION] {preview_desc}")

                risk_label = "🟢" if risk_score < safety.THRESHOLD_REVIEW else (
                    "🟡" if risk_score < safety.THRESHOLD_BLOCK else "🔴")
                reasons_html = ("<br><b>Risk:</b> " + ", ".join(risk_reasons)) if risk_reasons else ""
                msg = (
                    f"💡 <b>AI Proposal Ready (DRY RUN):</b><br>"
                    f"<b>Node:</b> {node} ({cluster})<br>"
                    f"<b>Action:</b> <code>{command}</code><br>"
                    f"<b>Reason:</b> {description}<br>"
                    f"<b>Safety:</b> {risk_label} score {risk_score}/100{reasons_html}<br>"
                    f"<i>Dry-run only in this phase — no SSH execution.</i>"
                )
                utils.send_to_teams(msg, "actions")

                state.frontend_queue.put_nowait({
                    "type": "new_action",
                    "text": f"New Action [dry_run, risk={risk_score}]: {command} ({node})"
                })

                # A match with an auto_execute rule is only RECORDED. The action stays
                # dry_run and waits for human approval — run_ssh_command_real used to
                # be called here, which only simulated the dry_run action anyway,
                # and the result was written as "executed" although nothing ran.
                allowed_rule = state.check_command_allowed(command)
                if (allowed_rule and allowed_rule.get('auto_execute') and
                        risk_score <= allowed_rule.get('risk_max', 30)):
                    state.log_action_event(action_id, "rule_match_simulated", actor="ai_auto",
                                           details={"rule_id": allowed_rule['id'],
                                                    "rule_pattern": allowed_rule['pattern']})
        else:
            utils.log_message(f"AI failed to generate valid command: {ai_response}")

    except json.JSONDecodeError:
        utils.log_message(f"Failed to parse AI JSON: {ai_response}")
    except Exception as e:
        utils.log_message(f"Error processing AI proposal: {e}")

def _record_fix_attempt_for_action(action_id, command, mgmt_node, failed=False,
                                   detail=''):
    """486: An intervention happened — have it verified.

    Called after a REAL execution, whatever the outcome. Distinguish:

      - the command did not run at all (dry-run, block, SSH failed) → not
        recorded, nothing happened on the machine and there is nothing to verify
      - the command ran and returned non-zero → RECORDED right away as `failed`.
        Something happened and we already know it did not help — waiting 15
        minutes for confirmation makes no sense. The record also feeds loop
        detection (541) and the memory of rejected proposals (527), so the same
        non-working command is not offered again.

    Without a problem_key there is nothing to compare (manual command outside an issue) → skipped.
    """
    try:
        act = state.get_action(action_id) or {}
        key = act.get('problem_key')
        if not key:
            return
        aid = state.record_fix_attempt(
            problem_key=key, command=command,
            host=act.get('node') or mgmt_node,
            applied_by=act.get('executed_by') or 'action')
        if failed and aid:
            state.close_fix_attempt(
                aid, 'failed',
                detail or 'Příkaz proběhl, ale skončil chybou — oprava nezabrala.')
    except Exception as e:
        utils.log_message(f"[486] Cannot record fix attempt: {e}")


# Cluster names that do not denote a machine. "OTHER" is the default cluster for
# hosts without a mapping, so on an instance without infrastructure_mapping every
# command ended with an attempt at `ssh other` — looking for a machine named like the group.
_GROUP_NAMES = {"OTHER", "INFRA", "UNKNOWN"}
# These, on the other hand, mean "run here" (internal server diagnostics).
_LOCAL_NAMES = {"", "LOCALHOST", "MANUAL"}


def _resolve_ssh_target(cluster, node=None):
    """Where to send the command: cluster mapping → local → action node → cluster.

    Returns (target, reason). The target is None when none of the options gives a
    machine — a clear refusal is better than SSH to a group name and waiting for
    "Could not resolve hostname".
    """
    for mapping in getattr(config, "INFRASTRUCTURE_MAPPING", []):
        if mapping.get("name") == cluster:
            return mapping.get("mgmt_node", "localhost"), "infrastructure_mapping"

    c = str(cluster or "").upper()
    if c in _LOCAL_NAMES:
        return "localhost", "local"

    # Without a mapping the real machine is in the capture's `node`, not in the cluster name.
    if node and str(node).upper() not in _GROUP_NAMES | _LOCAL_NAMES:
        return node, "action node"

    if c not in _GROUP_NAMES:
        return cluster, "cluster as hostname"

    return None, "unknown target"


def run_ssh_command_real(cluster, command, action_id=None, timeout: int = 30,
                         internal: bool = False, node=None):
    """internal=True: hardcoded read-only diagnostics from the server — skips the allowlist,
    but not the dry-run guard. Never use for commands derived from user input."""
    # Node from the stored action when the caller did not pass it — the real hostname is there.
    if node is None and action_id is not None:
        _act = state.get_action(action_id)
        if _act:
            node = _act.get("node")

    mgmt_node, target_reason = _resolve_ssh_target(cluster, node)
    if mgmt_node is None:
        err = (f"[BLOCKED] Unknown target host: cluster='{cluster}' is a group, not a machine, "
               f"and the action has no node. Add infrastructure_mapping or node.")
        utils.log_message(f"[!] {err}")
        if action_id is not None:
            state.update_action_status(action_id, "failed", output=err)
        return False, err

    # Per-action dry-run guard: if the stored action is mode='dry_run' OR the
    # safety classifier marks the command as block-worthy, never SSH-execute.
    forced_dry_run = False
    dry_run_cause = ""
    if action_id is not None:
        act = state.get_action(action_id)
        if act and act.get("mode") == "dry_run":
            forced_dry_run = True
            dry_run_cause = "action.mode=dry_run"
    if safety.is_blocked(command):
        forced_dry_run = True
        dry_run_cause = (dry_run_cause + "; " if dry_run_cause else "") + "safety.is_blocked"

    global_dry_run = bool(getattr(config, "ARGS", {}).get("DEBUG_MODE"))

    if forced_dry_run or global_dry_run:
        cause = dry_run_cause or "config.DEBUG_MODE"
        dry_run_output = (f"[DRY RUN: {cause}] Would execute on {mgmt_node} "
                          f"(target by: {target_reason}): {command}")
        utils.log_message(f"[DRY RUN] ({cause}) {mgmt_node}: {command}")
        dry_run_msg = (
            f"🛡️ <b>DRY RUN EXECUTION</b><br>"
            f"<b>Mgmt Node:</b> {mgmt_node} <i>({target_reason})</i><br>"
            f"<b>Command:</b> <code>{command}</code><br>"
            f"<b>Cause:</b> {cause}<br>"
            f"<i>Command was NOT executed (Safety Mode).</i>"
        )
        utils.send_to_teams(dry_run_msg, "actions")
        if action_id is not None:
            state.set_dry_run_output(action_id, dry_run_output)
            state.log_action_event(action_id, "dry_run_completed",
                                   details={"cause": cause, "mgmt_node": mgmt_node})
        return True, dry_run_output

    # 244: Pre-validation of the command against the allowlist (extra layer before SSH)
    if not internal and not _pre_validate_ssh_command(command):
        err = f"[BLOCKED-244] Command not in allowlist: {command[:80]}"
        # 487: add the reason and an allowed alternative to the refusal. A bare
        # "BLOCKED" led people to do it by hand outside Sentinel (losing the
        # audit), or to open the allowlist wider than needed.
        try:
            # NOTE: do NOT import `safety` here — it is already imported at module
            # level and a local import would make it a local variable for the
            # WHOLE function body. `safety.is_blocked()` above would then fail with
            # UnboundLocalError and break all SSH command execution.
            from . import policy
            info = policy.explain_block(command, safety, state.list_allowed_commands())
            if info.get('reasons'):
                err += f"\nReason: {', '.join(info['reasons'][:3])}"
            for alt in info.get('alternatives', [])[:2]:
                err += f"\nInstead you can use: {alt['command']}  ({alt['why']})"
            if info.get('hint'):
                err += f"\n{info['hint']}"
        except Exception as _pe:
            utils.log_message(f"[487] block explanation failed: {_pe}")
        utils.log_message(err)
        return False, err

    utils.log_message(f"Executing via {mgmt_node}: {command}")
    try:
        from .ssh_utils import build_ssh_cmd, ssh_env
        ssh_cmd = build_ssh_cmd(mgmt_node, command)
        result = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout, env=ssh_env())

        if result.returncode == 0:
            out = f"STDOUT: {result.stdout.strip()}"
            if action_id is not None:
                state.log_action_event(action_id, "executed",
                                       details={"mgmt_node": mgmt_node, "rc": 0})
                _record_fix_attempt_for_action(action_id, command, mgmt_node)
            return True, out
        else:
            # A non-zero return code does NOT MEAN there is nothing to read. `systemctl
            # status` returns 3 for a unit that is not running, `grep` 1 when it finds
            # nothing, `journalctl` non-zero for an empty result — and the useful text
            # is in STDOUT. It used to be discarded and diagnostics came back empty
            # exactly when the problem existed.
            parts = []
            if result.stdout.strip():
                parts.append(f"STDOUT: {result.stdout.strip()}")
            if result.stderr.strip():
                parts.append(f"STDERR: {result.stderr.strip()}")
            err = "\n".join(parts) or f"(no output, return code {result.returncode})"
            if action_id is not None:
                state.log_action_event(action_id, "failed",
                                       details={"mgmt_node": mgmt_node, "rc": result.returncode})
                _record_fix_attempt_for_action(
                    action_id, command, mgmt_node, failed=True,
                    detail=f"Příkaz skončil s kódem {result.returncode} — oprava nezabrala.")
            return False, err

    except subprocess.TimeoutExpired:
        if action_id is not None:
            state.log_action_event(action_id, "failed", details={"cause": "ssh_timeout"})
        return False, "SSH Timeout (30s)"
    except Exception as e:
        if action_id is not None:
            state.log_action_event(action_id, "failed", details={"cause": "ssh_exception", "err": str(e)})
        return False, f"SSH Exception: {str(e)}"
