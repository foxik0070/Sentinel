"""HTML rendering of issue cards and the status view of ChatService."""
from datetime import datetime
import base64
import html
import json
from . import config
from . import state
from . import utils


class RenderMixin:
    """Methods of ChatService: render group (moved unchanged)."""

    def _render_issue_card(self, i, role) -> str:
        kb64 = base64.b64encode(i['key'].encode()).decode()
        ts = i.get('last_seen', 'N/A').replace('T', ' ').split('.')[0]
        channel = i.get('channel_type', 'general').upper()
        # plugin_name comes from agent reports/syslog → escape it (the only field
        # of the card that had no escaping — stored XSS via <img onerror=...>)
        plugin_origin = html.escape(str(i.get('plugin_name', 'unknown')).upper())

        _ch_colors = getattr(config, 'CHANNEL_COLORS', {})
        border = _ch_colors.get(channel, _ch_colors.get('INFRA', '#aaa'))
        det_color = border

        extra_badge = ""
        card_class = ""
        _status = i.get('status', 'active')
        if _status == 'validating':
            border = "#0078d4"
            card_class = "validating-card"
            extra_badge = "<span class='validating-badge' style='color:#0078d4; margin-left:5px; font-weight:bold;'><i class='fa-solid fa-circle-notch fa-spin'></i> OVĚŘOVÁNÍ</span>"
        elif _status == 'acknowledged':
            border = "#f0ad4e"
            card_class = "acknowledged-card"
            ack_by = html.escape(i.get('acknowledged_by') or '')
            extra_badge = f"<span style='color:#f0ad4e; margin-left:5px; font-weight:bold;'><i class='fa-solid fa-check'></i> POTVRZENO{(' — ' + ack_by) if ack_by else ''}</span>"

        # Auto-remediation failed — strong highlighting
        _is_autofail = i.get('plugin_name', '').lower() == 'auto_remediation' or i.get('key','').startswith('AUTOFAIL|')
        if _is_autofail:
            border = "#ff4500"
            card_class = (card_class + " autofail-card").strip()
            extra_badge += "<span style='background:#ff4500; color:#fff; border-radius:4px; font-size:0.75em; padding:1px 6px; margin-left:6px; font-weight:bold;'>⚡ AUTO-OPRAVA SELHALA</span>"

        # Severity badge
        _sev = (i.get('severity') or '').lower()
        _sev_colors = {'critical': ('#ff4500', '🔴'), 'high': ('#fd7e14', '🟠'), 'medium': ('#ffc107', '🟡'), 'low': ('#6c757d', '⚪')}
        severity_badge = ""
        if _sev in _sev_colors:
            sc, si = _sev_colors[_sev]
            severity_badge = f"<span title='Priorita: {_sev}' style='color:{sc}; font-size:0.8em; margin-left:5px; cursor:pointer;' onclick=\"_setSeverity('{kb64}', this)\">{si} {_sev.upper()}</span>"
        elif role in ('admin', 'superadmin'):
            severity_badge = f"<span title='Nastavit prioritu' style='color:var(--text-muted); font-size:0.78em; margin-left:5px; cursor:pointer; opacity:0.5;' onclick=\"_setSeverity('{kb64}', this)\">⚪ —</span>"

        # Snooze state
        snoozed_until = i.get('snoozed_until')
        is_snoozed = False
        snooze_badge = ""
        if snoozed_until:
            from datetime import timezone as _tz
            try:
                su = datetime.fromisoformat(snoozed_until)
                if su.tzinfo is None:
                    su = su.replace(tzinfo=_tz.utc)
                if su > datetime.now(_tz.utc):
                    is_snoozed = True
                    snooze_label = su.strftime('%H:%M')
                    snooze_badge = (
                        f"<span style='color:#6c757d; margin-left:6px; font-size:0.82em;'>"
                        f"⏸ do {snooze_label}</span>"
                    )
                    border = "#444"
            except Exception:
                pass

        safe_host = html.escape(i.get('host', '?'))
        safe_msg = html.escape(i.get('last_line', ''))

        fix_btn = ""
        reanalyze_btn = ""
        ssh_btn = ""
        runbook_btn = ""
        if role in ['admin', 'superadmin', 'viewer']:
            raw_payload = f"{i.get('host','?')}: {i.get('last_line','')}"
            b64_payload = base64.b64encode(raw_payload.encode()).decode()
            fix_btn = f"<i class='fa-solid fa-wand-magic-sparkles' title='Autofix' style='cursor:pointer; color:#a855f7; font-size:1.15em; margin-right:12px; transition:opacity 0.2s;' onmouseover=\"this.style.opacity='0.7'\" onmouseout=\"this.style.opacity='1'\" onclick=\"openAutofixModal('{b64_payload}')\"></i>"
        if role in ['admin', 'superadmin']:
            reanalyze_btn = f"<i class='fa-solid fa-rotate-right issue-action-secondary' title='Re-analyze AI' style='cursor:pointer; color:var(--text-muted); font-size:1.1em; margin-right:12px; transition:color 0.2s;' onmouseover=\"this.style.color='var(--accent)'\" onmouseout=\"this.style.color='var(--text-muted)'\" onclick=\"_reanalyzeIssue('{kb64}')\"></i>"
            _host = html.escape(i.get('host', ''))
            if _host:
                ssh_btn = f"<i class='fa-solid fa-terminal issue-action-secondary' title='SSH na {_host}' style='cursor:pointer; color:var(--text-muted); font-size:1.1em; margin-right:12px; transition:color 0.2s;' onmouseover=\"this.style.color='var(--accent)'\" onmouseout=\"this.style.color='var(--text-muted)'\" onclick=\"openSshModal('{_host}')\"></i>"
            _plugin = html.escape(i.get('plugin_name', ''))
            _channel = html.escape(i.get('channel_type', ''))
            _ll_b64 = base64.b64encode((i.get('last_line', '') or '').encode()).decode()
            runbook_btn = f"<i class='fa-solid fa-book-open issue-action-secondary' title='Runbook' style='cursor:pointer; color:var(--text-muted); font-size:1.05em; margin-right:12px; transition:color 0.2s;' onmouseover=\"this.style.color='#fd7e14'\" onmouseout=\"this.style.color='var(--text-muted)'\" onclick=\"openRunbookModal('{_plugin}','{_channel}','{_ll_b64}')\"></i>"

        # JS argument in an HTML attribute: json.dumps makes a valid JS literal,
        # html.escape safely puts it into the attribute (the parser decodes the entities back).
        # Previously already-escaped text + .replace("'", "\\'") was used — but html.escape
        # turned the apostrophe into &#x27;, so replace had nothing to escape and
        # the parser decoded it back → escape from the JS string in onclick.
        share_arg = html.escape(json.dumps(
            f"[{ts}] [{i.get('plugin_name', 'unknown')}] {i.get('host', '?')}: {i.get('last_line', '')}"))
        comment_btn = (
            f"<span id='cbadge-{kb64}' onclick=\"openIssueCommentsModal('{kb64}')\" "
            f"title='Komentáře' style='cursor:pointer; color:var(--text-muted); font-size:1.15em; margin-right:12px; "
            f"display:inline-flex; align-items:center; gap:3px; transition:color 0.2s;' "
            f"onmouseover=\"this.style.color='var(--text-main)'\" onmouseout=\"this.style.color='var(--text-muted)'\">"
            f"<i class='fa-regular fa-comment-dots'></i></span>"
        )
        share_btn = f"<i class='fa-solid fa-share-nodes issue-action-secondary' title='Sdílet' style='cursor:pointer; color:var(--text-muted); font-size:1.15em; margin-right:12px; transition:color 0.2s;' onmouseover=\"this.style.color='var(--text-main)'\" onmouseout=\"this.style.color='var(--text-muted)'\" onclick=\"shareIssue({share_arg}, this)\"></i>"
        ignore_html = f"<i class='fa-solid fa-eye-slash' title='Ignorovat' style='cursor:pointer; color:var(--text-muted); font-size:1.15em; margin-right:12px; transition:color 0.2s;' onmouseover=\"this.style.color='var(--text-main)'\" onmouseout=\"this.style.color='var(--text-muted)'\" onclick=\"triggerAction('ignore_key {kb64}')\"></i>" if role in ['admin', 'superadmin'] else ""
        delete_html = f"<i class='fa-solid fa-trash' title='Smazat' style='cursor:pointer; color:#c50f1f; font-size:1.15em; transition:opacity 0.2s;' onmouseover=\"this.style.opacity='0.7'\" onmouseout=\"this.style.opacity='1'\" onclick=\"triggerAction('delete_key {kb64}')\"></i>" if role in ['admin', 'superadmin'] else ""

        if role in ['admin', 'superadmin']:
            if is_snoozed:
                snooze_btn = (
                    f"<i class='fa-solid fa-bell issue-action-secondary' title='Zrušit odložení' style='cursor:pointer; color:#ffc107; "
                    f"font-size:1.15em; margin-right:12px;' onclick=\"unsnoozeIssue('{kb64}')\"></i>"
                )
            else:
                snooze_btn = (
                    f"<i class='fa-solid fa-clock issue-action-secondary' title='Odložit' style='cursor:pointer; color:var(--text-muted); "
                    f"font-size:1.15em; margin-right:12px; transition:color 0.2s;' "
                    f"onmouseover=\"this.style.color='var(--text-main)'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                    f"onclick=\"snoozeIssue('{kb64}', this)\"></i>"
                )
            if _status == 'acknowledged':
                ack_btn = (
                    f"<i class='fa-solid fa-rotate-left' title='Zrušit potvrzení' style='cursor:pointer; color:#f0ad4e; "
                    f"font-size:1.15em; margin-right:12px;' onclick=\"_unackIssue('{kb64}')\"></i>"
                )
            else:
                ack_btn = (
                    f"<i class='fa-solid fa-check-double' title='Potvrdit (Acknowledge)' style='cursor:pointer; color:var(--text-muted); "
                    f"font-size:1.15em; margin-right:12px; transition:color 0.2s;' "
                    f"onmouseover=\"this.style.color='#f0ad4e'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                    f"onclick=\"_ackIssue('{kb64}')\"></i>"
                )
        else:
            snooze_btn = ""
            ack_btn = ""

        card_opacity = "opacity:0.55;" if is_snoozed else ""

        # SLA badge
        _sla_badge = ""
        _sla_rules = getattr(config, 'SLA_RULES', {})
        _ch_lower = channel.lower()
        if _sla_rules and _ch_lower in _sla_rules:
            _sla_hours = _sla_rules[_ch_lower]
            _fs = i.get('first_seen') or i.get('last_seen', '')
            if _fs:
                try:
                    from datetime import timezone as _tz2
                    _fs_dt = datetime.fromisoformat(_fs)
                    if _fs_dt.tzinfo is None:
                        _fs_dt = _fs_dt.replace(tzinfo=_tz2.utc)
                    _age_h = (datetime.now(_tz2.utc) - _fs_dt).total_seconds() / 3600
                    _remaining = _sla_hours - _age_h
                    if _remaining < 0:
                        _sla_badge = f"<span style='background:#dc3545; color:#fff; border-radius:4px; font-size:0.72em; padding:1px 6px; margin-left:5px; font-weight:bold;'>⏰ SLA +{abs(_remaining):.1f}h</span>"
                    elif _remaining < _sla_hours * 0.25:
                        _sla_badge = f"<span style='background:#fd7e14; color:#fff; border-radius:4px; font-size:0.72em; padding:1px 6px; margin-left:5px;'>⏰ {_remaining:.1f}h</span>"
                except Exception:
                    pass

        # Stale badge — issue not re-detected for a long time (>50 % of its TTL)
        _stale_badge = ""
        _age_lbl = utils.stale_age_label(i)
        if _age_lbl:
            _stale_badge = (
                f"<span title='Naposledy detekováno před {_age_lbl} — možná už neplatí. "
                f"Klikni pro ověření.' onclick=\"_recheckIssue('{kb64}')\" "
                f"style='background:rgba(108,117,125,.2);color:#adb5bd;border:1px solid rgba(108,117,125,.4);"
                f"border-radius:4px;font-size:.72em;padding:1px 6px;margin-left:5px;cursor:pointer;'>"
                f"🕓 {_age_lbl} bez detekce</span>"
            )

        recheck_btn = ""
        if role in ['admin', 'superadmin']:
            recheck_btn = (
                f"<i class='fa-solid fa-stethoscope issue-action-secondary' title='Ověřit platnost (recheck)' "
                f"style='cursor:pointer; color:var(--text-muted); font-size:1.1em; margin-right:12px; transition:color 0.2s;' "
                f"onmouseover=\"this.style.color='#20c997'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                f"onclick=\"_recheckIssue('{kb64}')\"></i>"
            )

        # Assignee badge
        _assignee = i.get('assigned_to')
        _assignee_badge = ""
        if _assignee:
            _safe_assignee = html.escape(str(_assignee)[:20])
            _assignee_badge = (
                f"<span title='Přiřazeno: {_safe_assignee}' onclick=\"_openAssignPicker('{kb64}')\" "
                f"style='background:rgba(0,120,212,.15);color:#a3cfff;border:1px solid rgba(0,120,212,.3);"
                f"border-radius:10px;font-size:.72em;padding:1px 7px;margin-left:5px;cursor:pointer;'>"
                f"@{_safe_assignee}</span>"
            )
        elif role in ('admin', 'superadmin'):
            _assignee_badge = (
                f"<span onclick=\"_openAssignPicker('{kb64}')\" title='Přiřadit' "
                f"style='color:var(--text-muted);font-size:.72em;margin-left:5px;cursor:pointer;opacity:.4;'>@—</span>"
            )

        occ = i.get('occurrence_count', 1) or 1
        occ_badge = (
            f" <span title='Počet výskytů' style='background:#555; color:#fff; border-radius:10px; "
            f"font-size:0.72em; padding:1px 6px; margin-left:4px; font-weight:bold;'>×{occ}</span>"
        ) if occ > 1 else ""

        first_seen_str = ""
        if occ > 1 and i.get('first_seen'):
            try:
                fs = datetime.fromisoformat(i['first_seen'])
                first_seen_str = f" <span title='První výskyt' style='color:var(--text-muted); font-size:0.75em;'>od {fs.strftime('%d.%m %H:%M')}</span>"
            except Exception:
                pass

        # Layout via shared classes (.issue-row-inner / .issue-content-area /
        # .issue-actions) — same as in routes/issues.py. Previously these were inline
        # flex styles no media query matched, so on mobile the card stretched
        # beyond the viewport and .status-wrapper cut it off.
        return (f"<div class='{card_class}' data-issue-card='1' data-issue-key='{kb64}' "
                f"style='background:var(--card-bg); border-left:4px solid {border}; padding:8px 12px; margin-bottom:6px; "
                f"color:var(--text-main); "
                f"border-right:1px solid var(--card-border); border-top:1px solid var(--card-border); border-bottom:1px solid var(--card-border); {card_opacity}'>"
                f"<div class='issue-row-inner'>"
                f"<div class='issue-content-area'>"
                f"<div class='issue-meta-row'>"
                f"<small style='color:var(--text-muted); font-size:0.8em;'>🕒 {ts} | <b style='color:{det_color};'>[{plugin_origin}]</b>{occ_badge}{first_seen_str}{extra_badge}{snooze_badge}{severity_badge}{_sla_badge}{_stale_badge}{_assignee_badge}</small>"
                f"<small class='issue-channel-badge' style='background:rgba(255,255,255,0.05); padding:1px 5px; border-radius:3px; font-size:0.75em; color:var(--text-muted);'>{channel}</small>"
                f"</div>"
                f"<span style='font-size:0.95em; word-break:break-word;'><b>{safe_host}</b>: {safe_msg}</span>"
                f"</div>"
                f"<div class='issue-actions'>{fix_btn}{reanalyze_btn}{recheck_btn}{runbook_btn}{ssh_btn}{ack_btn}{snooze_btn}{comment_btn}{share_btn}{ignore_html}{delete_html}</div>"
                f"</div>"
                f"</div>")

    _GROUP_COLLAPSE_AT = 3

    def get_status_html(self, role):
        all_active = state.get_active_issues(include_snoozed=True)
        visible_active = [
            i for i in all_active
            if i.get('key') not in self.ignored_issues
            and (role in ('admin', 'superadmin') or i.get('channel_type', '').lower() != 'root')
        ]
        from . import scope_policy
        snoozed_count = (sum(1 for i in visible_active if i.get('snoozed_until')) if scope_policy.allow_fn()
                         else state.get_snoozed_count())
        non_snoozed = [i for i in visible_active if not i.get('snoozed_until')]
        snooze_note = (
            f" <span style='font-size:0.7em; color:#6c757d; font-weight:normal;'>⏸ {snoozed_count} odloženo</span>"
            if snoozed_count else ""
        )
        header_html = (
            f"<div class='status-header' onclick='toggleStatus(this)'>"
            f"<h3 style='color:var(--text-main); margin:0; cursor:pointer;'>"
            f"DETECTED ISSUES ({len(non_snoozed)}){snooze_note}"
            f" <span style='font-size:0.8em; color:var(--text-muted);'>▼</span></h3></div>"
        )
        body_html = "<div class='status-body'>"

        if visible_active:
            # Group by plugin_name, preserving insertion order
            groups: dict[str, list] = {}
            for i in visible_active:
                groups.setdefault(i.get('plugin_name', 'unknown'), []).append(i)

            for plugin_key, issues in groups.items():
                threshold = self._GROUP_COLLAPSE_AT
                visible_issues = issues[:threshold]
                overflow = issues[threshold:]

                for i in visible_issues:
                    body_html += self._render_issue_card(i, role)

                if overflow:
                    gid = base64.b64encode(plugin_key.encode()).decode().replace('=', '')[:12]
                    n = len(overflow)
                    label_show = f"+ {n} more [{plugin_key.upper()}] ▼"
                    label_hide = f"− hide [{plugin_key.upper()}] ▲"
                    toggle_js = (
                        f"var g=document.getElementById('grp-{gid}');"
                        f"if(g.style.display==='none'){{g.style.display='block';this.textContent='{label_hide}';}}"
                        f"else{{g.style.display='none';this.textContent='{label_show}';}}"
                    )
                    body_html += (
                        f"<div data-group-row='1' style='text-align:center; margin:-2px 0 6px 0;'>"
                        f"<span style='font-size:0.78em; color:var(--text-muted); cursor:pointer; "
                        f"text-decoration:underline; user-select:none;' onclick=\"{toggle_js}\">"
                        f"{label_show}</span></div>"
                        f"<div id='grp-{gid}' style='display:none;'>"
                    )
                    for i in overflow:
                        body_html += self._render_issue_card(i, role)
                    body_html += "</div>"

            export_btn = ("<a href='/api/export/incidents.csv' style='color:var(--text-muted); font-size:0.8em; text-decoration:underline; margin-right:12px;'><i class='fa-solid fa-file-csv'></i> incidents</a>"
                          "<a href='/api/export/telemetry.csv' style='color:var(--text-muted); font-size:0.8em; text-decoration:underline; margin-right:12px;'><i class='fa-solid fa-file-csv'></i> telemetry</a>")
            delete_all = ""
            if role in ['admin', 'superadmin']:
                delete_all = "<span style='color:var(--text-muted); font-size:0.8em; cursor:pointer; text-decoration:underline;' onclick=\"triggerAction('delete_all_issues')\">smazat vše</span>"
            body_html += f"<div style='margin-top:10px; text-align:right;'>{export_btn}{delete_all}</div>"
        else:
            body_html += "<div style='color:#107c10; text-align:center; padding:15px; font-weight:bold;'><i class='fa-solid fa-check-circle'></i> System OK</div>"

        body_html += "</div>"
        return f"<div class='status-wrapper'>{header_html}{body_html}</div>"
