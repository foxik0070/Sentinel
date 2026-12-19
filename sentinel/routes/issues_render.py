"""Issue card / modal HTML rendering (closure over the service)."""
import base64
import html
import os
import logging
import json
from flask import g
from .. import user_notify
from .. import (state, config, utils)

logger = logging.getLogger("sentinel.chat")
from .issues_helpers import (banned_sources, _card_chips, _duration_badge,
                             _detector_name, _text_issue)


def make_modal_renderer(service):
    def generate_modal_issues_html(target_channel, include_snoozed=False):
        """Generates clean HTML for the dedicated modal window of a channel."""
        all_active = state.get_active_issues(include_snoozed=include_snoozed)
        _tag_map = state.get_tag_counts()  # {kb64: [tag, ...]}
        # Comments are always shown on the card, hence one query for the whole
        # list — otherwise each card would make its own. Ones older than the last
        # few stay in the modal under the badge.
        _comments_map = state.get_issue_comments_bulk()
        # Router blocks of Aegis findings, by signature (one query per list).
        _aeg_blocks = {}
        _aeg_by_ip = {}
        if any(str(i.get('key') or '').startswith('AEGIS|') for i in all_active):
            try:
                from .. import aegis_block
                _aeg_blocks = aegis_block.active_by_sid()
                _aeg_by_ip = aegis_block.active_by_ip()
            except Exception:
                _aeg_blocks = {}

        filtered = []
        for i in all_active:
            if i.get('key') in service.ignored_issues:
                continue

            # A single function decides the list of findings (channels.issue_list) — the same
            # as the bar and the overview, so the numbers in the header match the window.
            from .. import channels
            i['_ch'] = channels.issue_list(i)

            if target_channel == 'all':
                # Unified list: everything except RT (has its own table); ROOT only for those
                # who may also see it in its own window.
                if i['_ch'] != 'rt' and (i['_ch'] != 'root' or g.root_scope or g.user_role in ('admin', 'superadmin')):
                    filtered.append(i)
            elif i['_ch'] == target_channel:
                filtered.append(i)

        # Apply user's saved drag order
        saved_order = state.get_issue_user_order(g.username, target_channel)
        if saved_order:
            order_map = {k: i for i, k in enumerate(saved_order)}
            filtered.sort(key=lambda x: order_map.get(
                base64.b64encode(x['key'].encode()).decode(), 99999))

        if (target_channel == 'root' and not g.root_scope
                and g.user_role not in ('admin', 'superadmin')):
            return "<div style='color:var(--error); padding:15px;'>⛔ <span data-i18n='sv_access_denied_admin'>Přístup odepřen. Tuto sekci může vidět pouze Admin/Superadmin.</span></div>"

        if not filtered:
            return "<div style='color:var(--success); text-align:center; padding:30px; font-weight:bold;'><i class='fa-solid fa-check-circle' style='font-size:2em; display:block; margin-bottom:10px;'></i> <span data-i18n='sv_channel_clean'>V tomto okruhu je aktuálně čisto.</span></div>"

        import json as _json
        _LABEL_COLORS = ['', '#ef4444', '#f97316', '#eab308', '#22c55e', '#3b82f6', '#a855f7', '#ec4899']

        _SRC_ICONS = {
            "agent": ("fa-solid fa-server", "#4da6ff"),
            "infra": ("fa-solid fa-file-lines", "var(--accent)"),
            "security": ("fa-solid fa-shield-halved", "var(--error)"),
            "clusters": ("fa-solid fa-cubes", "#10b981"),
            "icinga": ("fa-solid fa-heartbeat", "#fd7e14"),
            "ecc": ("fa-solid fa-memory", "#a855f7"),
            "root": ("fa-solid fa-user-secret", "#ffc107"),
        }

        def _render_correlated(issue):
            raw = issue.get("correlated_issues")
            if not raw:
                return ""
            try:
                items = _json.loads(raw) if isinstance(raw, str) else raw
            except (ValueError, TypeError):
                return ""
            if not items:
                return ""
            rows = ""
            for c in items[:6]:
                src = (c.get("source") or "?").lower()
                icon_cls, icon_color = _SRC_ICONS.get(src, ("fa-solid fa-circle-info", "var(--text-muted)"))
                safe_host = html.escape(str(c.get("host", "?")))
                safe_msg = html.escape(str(c.get("msg", ""))[:100])
                reason_tags = " ".join(
                    f"<span style='background:rgba(0,120,212,.15);color:#4da6ff;border-radius:3px;padding:1px 5px;font-size:.7em;'>{html.escape(r)}</span>"
                    for r in (c.get("reason") or [])[:3]
                )
                rows += (
                    f"<div style='display:flex;align-items:flex-start;gap:6px;padding:3px 0;border-bottom:1px solid rgba(255,255,255,.04);'>"
                    f"<i class='{icon_cls}' style='color:{icon_color};font-size:.85em;margin-top:2px;flex-shrink:0;' title='{html.escape(src)}'></i>"
                    f"<div style='flex:1;min-width:0;'>"
                    f"<b style='font-size:.8em;'>{safe_host}</b> "
                    f"<span style='color:var(--text-muted);font-size:.78em;'>{safe_msg}</span>"
                    f"<div style='margin-top:2px;display:flex;gap:3px;flex-wrap:wrap;'>{reason_tags}</div>"
                    f"</div></div>"
                )
            return (
                f"<div style='margin-top:8px;padding:8px 10px;background:rgba(0,120,212,.06);border:1px solid rgba(0,120,212,.2);border-radius:5px;'>"
                f"<div style='font-size:.78em;color:#4da6ff;font-weight:bold;margin-bottom:4px;'>"
                f"<i class='fa-solid fa-link' style='margin-right:4px;'></i><span data-i18n='sv_related_reports'>Související hlášení</span> ({len(items)})</div>"
                f"{rows}</div>"
            )

        def _render_rt_card(i):
            """Dedicated renderer for RT ticket cards."""
            kb64 = base64.b64encode(i['key'].encode()).decode()
            _key = i.get('key', '')
            _rt_parts = _key.split('|')
            _rt_queue = html.escape(_rt_parts[1]) if len(_rt_parts) >= 2 else '?'
            _rt_tid = _rt_parts[2] if len(_rt_parts) >= 3 else ''
            _rt_cfg = getattr(config, 'RT_CONFIG', {})
            _rt_base = (_rt_cfg.get('url') or '').rstrip('/')

            raw_msg = i.get('last_line') or ''
            import re as _re_rt
            _subj_m = _re_rt.match(r'RT #\d+ \[[^\]]+\] \w+:\s*(.+?)(?:\s*\|)', raw_msg)
            subject = html.escape(_subj_m.group(1).strip() if _subj_m else raw_msg)

            owner = "Nobody"
            age_h = ""
            sla_info = ""
            status_raw = "new"
            for part in raw_msg.split('|'):
                p = part.strip()
                if p.startswith('Owner:'):
                    owner = html.escape(p[6:].strip())
                elif p.startswith('Age:'):
                    age_h = html.escape(p[4:].strip())
                elif 'SLA' in p:
                    sla_info = html.escape(p.strip())
            _st_m = _re_rt.match(r'RT #\d+ \[[^\]]+\] (\w+):', raw_msg)
            if _st_m:
                status_raw = _st_m.group(1).lower()

            _st_colors = {
                'new': ('#ffc107', '#111'), 'open': ('#0078d4', '#fff'),
                'stalled': ('#6c757d', '#fff'), 'waiting': ('#fd7e14', '#fff'),
            }
            _bg, _fg = _st_colors.get(status_raw, ('#555', '#fff'))
            status_badge = (
                f"<span style='background:{_bg};color:{_fg};border-radius:3px;padding:1px 8px;"
                f"font-size:.75em;font-weight:bold;text-transform:uppercase;'>{html.escape(status_raw)}</span>"
            )

            sla_badge = ""
            if sla_info:
                if 'BREACH' in sla_info.upper():
                    sla_badge = f"<span style='background:rgba(197,15,31,.2);color:#ff4444;border:1px solid rgba(197,15,31,.4);border-radius:3px;padding:1px 6px;font-size:.72em;font-weight:bold;'><i class='fa-solid fa-clock' style='margin-right:3px;'></i>{sla_info}</span>"
                else:
                    sla_badge = f"<span style='background:rgba(16,185,129,.15);color:#10b981;border:1px solid rgba(16,185,129,.3);border-radius:3px;padding:1px 6px;font-size:.72em;'><i class='fa-regular fa-clock' style='margin-right:3px;'></i>{sla_info}</span>"

            severity = (i.get('severity') or 'low').lower()
            _sev_colors = {'critical': '#ef4444', 'high': '#f97316', 'medium': '#eab308', 'low': '#6c757d'}
            _sev_c = _sev_colors.get(severity, '#6c757d')

            rt_link = ""
            if _rt_tid and _rt_base:
                _rt_url = html.escape(f"{_rt_base}/Ticket/Display.html?id={_rt_tid}")
                rt_link = _rt_url

            is_priv = g.user_role in ('admin', 'superadmin', 'operator')
            actions_html = ""
            if rt_link:
                actions_html += (
                    f"<a href='{rt_link}' target='_blank' rel='noopener' title='Otevřít v RT' data-i18n-title='sv_rt_open_in' "
                    f"style='display:inline-flex;align-items:center;gap:4px;padding:3px 10px;background:rgba(253,126,20,.12);border:1px solid rgba(253,126,20,.3);color:#fd7e14;border-radius:4px;font-size:.78em;text-decoration:none;cursor:pointer;'>"
                    f"<i class='fa-solid fa-up-right-from-square'></i> RT #{html.escape(_rt_tid)}</a> "
                )
            if is_priv and _rt_tid:
                actions_html += (
                    f"<button onclick=\"_rtCommentToggle('{kb64}','{html.escape(_rt_tid)}')\" title='Komentovat v RT' data-i18n-title='sv_rt_comment_in' "
                    f"style='padding:3px 10px;background:rgba(0,120,212,.12);border:1px solid rgba(0,120,212,.3);color:#4da6ff;border-radius:4px;font-size:.78em;cursor:pointer;'>"
                    f"<i class='fa-solid fa-comment-medical'></i> <span data-i18n='sv_rt_comment'>Komentovat</span></button> "
                )
                actions_html += (
                    f"<button onclick=\"_rtTake('{kb64}','{html.escape(_rt_tid)}')\" title='Převzít tiket' data-i18n-title='sv_rt_take_ticket' "
                    f"style='padding:3px 10px;background:rgba(16,185,129,.12);border:1px solid rgba(16,185,129,.3);color:#10b981;border-radius:4px;font-size:.78em;cursor:pointer;'>"
                    f"<i class='fa-solid fa-hand'></i> <span data-i18n='sv_rt_take'>Převzít</span></button> "
                )
                actions_html += (
                    f"<select onchange=\"_rtStatus('{kb64}','{html.escape(_rt_tid)}',this.value);this.selectedIndex=0\" "
                    f"style='padding:3px 8px;background:var(--input-bg);color:var(--text-muted);border:1px solid var(--border);border-radius:4px;font-size:.78em;cursor:pointer;'>"
                    f"<option value='' data-i18n='sv_rt_status_ph'>Stav…</option>"
                    f"<option value='open'>Open</option>"
                    f"<option value='stalled'>Stalled</option>"
                    f"<option value='resolved'>Resolved</option>"
                    f"</select> "
                )
            if g.user_role in ('admin', 'superadmin'):
                actions_html += (
                    f"<i class='fa-solid fa-eye-slash' title='Skrýt ze Sentinel' data-i18n-title='sv_hide_from_sentinel' style='cursor:pointer;color:var(--text-muted);font-size:.95em;margin-left:8px;transition:color .2s;' "
                    f"onmouseover=\"this.style.color='#ffc107'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                    f"onclick=\"fetch('/api/issues/{kb64}/ignore',{{method:'POST'}}).then(()=>refreshModalIssuesContent(false));\"></i> "
                )
                actions_html += (
                    f"<i class='fa-solid fa-trash' title='Smazat' data-i18n-title='delete_btn' style='cursor:pointer;color:var(--text-muted);font-size:.95em;margin-left:4px;transition:color .2s;' "
                    f"onmouseover=\"this.style.color='var(--error)'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                    f"onclick=\"fetch('/api/issues/{kb64}/delete',{{method:'POST'}}).then(()=>setTimeout(()=>refreshModalIssuesContent(false),300));\"></i>"
                )

            return f"""<div class="modal-content" data-issue-card="1" data-issue-key="{kb64}" style='background:rgba(255,255,255,0.02);border:1px solid var(--border);border-left:4px solid {_sev_c};padding:10px 12px;margin-bottom:6px;border-radius:4px;'>
                <div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
                    <span style='font-weight:bold;font-size:.95em;color:var(--text-main);'><i class='fa-solid fa-ticket' style='color:#fd7e14;margin-right:4px;'></i>#{html.escape(_rt_tid)}</span>
                    <span style='color:var(--text-muted);font-size:.82em;'>{_rt_queue}</span>
                    {status_badge}
                    {sla_badge}
                    <span style='color:var(--text-muted);font-size:.78em;margin-left:auto;'><i class='fa-regular fa-clock'></i> {age_h}</span>
                </div>
                <div style='margin-top:6px;font-size:.9em;color:var(--text-main);'>{subject}</div>
                <div style='margin-top:4px;display:flex;align-items:center;gap:12px;font-size:.8em;color:var(--text-muted);'>
                    <span><i class='fa-solid fa-user' style='margin-right:3px;'></i>{owner}</span>
                </div>
                <div style='margin-top:8px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;'>
                    {actions_html}
                </div>
                <div id='rtc-{kb64}' style='display:none;margin-top:6px;'>
                    <div style='display:flex;gap:6px;'>
                        <input type='text' id='rtc-inp-{kb64}' placeholder='RT komentář…' data-i18n-placeholder='sv_rt_comment_ph' autocomplete='off'
                          style='flex:1;padding:5px 8px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.82em;'
                          onkeydown="if(event.key==='Enter')_rtCommentSubmit('{kb64}');if(event.key==='Escape')document.getElementById('rtc-{kb64}').style.display='none'">
                        <button onclick="_rtCommentSubmit('{kb64}')" style='padding:4px 10px;background:#fd7e14;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.82em;' data-i18n='sv_send'>Odeslat</button>
                        <button onclick="document.getElementById('rtc-{kb64}').style.display='none'" style='padding:4px 8px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.82em;'>&#10005;</button>
                    </div>
                    <div id='rtc-msg-{kb64}' style='font-size:.75em;min-height:14px;margin-top:3px;'></div>
                </div>
                {_render_correlated(i)}
            </div>"""

        def _render_issue_card(i):
            if i.get('key', '').startswith('RT|'):
                return _render_rt_card(i)
            kb64 = base64.b64encode(i['key'].encode()).decode()
            ts = (i.get('last_seen') or 'N/A').replace('T', ' ').split('.')[0]
            # escape — plugin_name comes from agent reports/syslog (stored XSS)
            plugin_origin = html.escape(_detector_name(i.get('plugin_name')) if i.get('plugin_name')
                                        else (i.get('channel_type') or '?').upper())
            safe_host = html.escape(i.get('host') or '?')
            raw_msg = _text_issue(i)
            safe_msg = html.escape(raw_msg)
            safe_msg_title = safe_msg.replace("'", "&#39;")
            # see chat_service._render_issue_card — json.dumps (JS literal)
            # + html.escape (attribute); the old .replace("'","\\'") on already escaped
            # text was ineffective and allowed breaking out of onclick
            share_arg = html.escape(json.dumps(
                f"[{ts}] [{i.get('plugin_name') or '?'}] {i.get('host') or '?'}: {raw_msg}"))
            # How long the finding has lasted. Previously "×count" — but the count grows with
            # every agent confirmation (every minute), so "×23967" said nothing.
            occ = i.get('occurrence_count', 1) or 1
            occ_badge = _duration_badge(i.get('first_seen'))
            # Dependencies
            deps = _json.loads(i.get('depends_on') or '[]')
            dep_badge = ""
            if deps:
                dep_badge = f"<span title='Závisí na {len(deps)} issue(s)' style='background:rgba(253,126,20,.2);color:#fd7e14;border:1px solid rgba(253,126,20,.4);border-radius:10px;font-size:.7em;padding:1px 6px;margin-left:4px;cursor:pointer;' onclick=\"_openDependsModal('{kb64}')\"><i class='fa-solid fa-link'></i> {len(deps)}</span>"
            # Tags
            tags_html = ""
            issue_tags = _tag_map.get(kb64, [])
            if issue_tags:
                tags_html = "<div style='margin-top:4px; display:flex; flex-wrap:wrap; gap:3px;'>" + "".join(
                    f"<span onclick=\"_filterByTag('{html.escape(t)}')\" style='background:rgba(0,120,212,0.2); color:#a3cfff; border:1px solid rgba(0,120,212,0.3); border-radius:10px; font-size:0.72em; padding:1px 7px; cursor:pointer;'>#{html.escape(t)}</span>"
                    for t in issue_tags
                ) + "</div>"
            fix_btn = ""
            if g.user_role in ['admin', 'superadmin', 'viewer']:
                b64_payload2 = base64.b64encode(f"{i.get('host','?')}: {i.get('last_line','')}".encode()).decode()
                fix_btn = f"<i class='fa-solid fa-wand-magic-sparkles' title='Autofix' style='cursor:pointer; color:#a855f7; font-size:1.1em; margin-right:12px;' onclick=\"_navPushIssues(); openAutofixModal('{b64_payload2}'); closeIssuesModal();\"></i>"
            # Stale badge — issue not re-detected for a long time (>50 % of its TTL)
            stale_badge = ""
            _age_lbl = utils.stale_age_label(i)
            if _age_lbl:
                stale_badge = (
                    f"<span title='Naposledy detekováno před {_age_lbl} — možná už neplatí. Klikni pro ověření.' "
                    f"onclick=\"_recheckIssue('{kb64}');setTimeout(()=>refreshModalIssuesContent(false),1200);\" "
                    f"style='background:rgba(108,117,125,.2);color:#adb5bd;border:1px solid rgba(108,117,125,.4);"
                    f"border-radius:4px;font-size:.72em;padding:1px 6px;margin-left:5px;cursor:pointer;'>🕓 {_age_lbl}</span>"
                )
            # Expandable list of all records per technology (f2b/security and similar)
            records_html = ""
            # Detectors send the list either under `records`, or nested
            # in `details`. Without the second variant SEC| reports showed nothing.
            _recs = i.get('records') or []
            if not _recs:
                _d = i.get('details')
                if isinstance(_d, dict):
                    _recs = _d.get('records') or []
            if _recs:
                def _type(r):
                    # The detector writes `types` (several types), the card expected `type`,
                    # so the column stayed empty.
                    return str(r.get('type') or r.get('types') or '')

                def _when(r):
                    t = str(r.get('last') or r.get('last_seen') or '')
                    return t.replace('T', ' ')[:16]

                _rows = "".join(
                    f"<tr><td style='padding:2px 8px;font-family:monospace;'>{html.escape(str(r.get('ip','?')))}</td>"
                    f"<td style='padding:2px 8px;color:var(--text-muted);'>{html.escape(_type(r))}</td>"
                    f"<td style='padding:2px 8px;text-align:right;'>×{r.get('count',1)}</td>"
                    f"<td style='padding:2px 8px;color:var(--text-muted);white-space:nowrap;'>{html.escape(_when(r))}</td></tr>"
                    for r in _recs[:300]
                )
                _more = (f"<div style='color:var(--text-muted);font-size:.72em;padding:3px 8px;'>+{len(_recs)-300} <span data-i18n='sv_more_ellipsis'>dalších…</span></div>"
                         if len(_recs) > 300 else "")
                # Where the report comes from. With grouping by cluster `host` was the CLUSTER
                # name, so the card did not show which node reports it —
                # the only hint was the log name, which was not displayed anywhere.
                _source = ""
                _lf = i.get('log_file') or ''
                if _lf:
                    _source = (f"<div style='color:var(--text-muted);font-size:.72em;"
                              f"padding:3px 8px;border-bottom:1px solid var(--border);'>"
                              f"<span data-i18n='sv_source_label'>Zdroj:</span> <span style='font-family:monospace;'>"
                              f"{html.escape(os.path.basename(_lf))}</span></div>")
                _header_html = ("<tr style='color:var(--text-muted);font-size:.9em;'>"
                             "<th style='text-align:left;padding:2px 8px;' data-i18n='sv_col_address'>Adresa</th>"
                             "<th style='text-align:left;padding:2px 8px;' data-i18n='sv_col_type'>Typ</th>"
                             "<th style='text-align:right;padding:2px 8px;' data-i18n='sv_col_attempts'>Pokusů</th>"
                             "<th style='text-align:left;padding:2px 8px;' data-i18n='last_seen_col'>Naposled</th></tr>")
                records_html = (
                    # Key for the list refresh every 3 s — without it the
                    # expanded record list closed again immediately.
                    f"<details data-group-key='rec:{kb64}' style='margin-top:6px;'>"
                    f"<summary style='cursor:pointer;color:var(--accent);font-size:.8em;'>📋 {len(_recs)} <span data-i18n='sv_records'>záznamů</span> — {safe_host}</summary>"
                    "<div style='max-height:320px;overflow:auto;margin-top:4px;border:1px solid var(--border);border-radius:4px;'>"
                    f"{_source}"
                    f"<table style='width:100%;border-collapse:collapse;font-size:.78em;'>{_header_html}{_rows}</table>{_more}</div></details>"
                )
            # 136: Colour label
            lc = i.get('label_color') or ''
            dot_style = f"background:{lc};" if lc else "background:rgba(255,255,255,.12);"
            if g.user_role in ('admin', 'superadmin'):
                _no_color_i18n = " data-i18n-title='sv_no_color'"
                picker_swatches = "".join(
                    f"<span onclick=\"_lcSet('{kb64}','{c}')\" title='{c or 'Bez barvy'}'{'' if c else _no_color_i18n} "
                    f"style='display:inline-block;width:16px;height:16px;border-radius:50%;cursor:pointer;"
                    f"background:{c if c else 'rgba(255,255,255,.1)'};border:2px solid {('var(--accent)' if c==lc else 'transparent')};'></span>"
                    for c in _LABEL_COLORS
                )
                label_dot = (
                    f"<span id='lc-dot-{kb64}' title='Barevný štítek' data-i18n-title='sv_color_label' onclick=\"_lcToggle('{kb64}')\" "
                    f"style='display:inline-block;width:12px;height:12px;border-radius:50%;flex-shrink:0;cursor:pointer;margin-right:4px;{dot_style}'></span>"
                    f"<div id='lc-picker-{kb64}' style='display:none;position:absolute;z-index:50;background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:6px 8px;display:none;gap:4px;align-items:center;box-shadow:0 4px 16px rgba(0,0,0,.4);'>"
                    f"{picker_swatches}</div>"
                )
            else:
                label_dot = f"<span style='display:inline-block;width:12px;height:12px;border-radius:50%;flex-shrink:0;margin-right:4px;{dot_style}'></span>" if lc else ""

            inline_comment = ""
            if g.user_role in ('admin', 'superadmin'):
                inline_comment = (
                    f"<div id='ic-{kb64}' style='display:none;margin-top:6px;'>"
                    f"<div style='display:flex;gap:6px;'>"
                    f"<input type='text' id='ic-inp-{kb64}' placeholder='Rychlý komentář…' data-i18n-placeholder='sv_quick_comment_ph' autocomplete='off' "
                    f"style='flex:1;padding:5px 8px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.82em;' "
                    f"onkeydown=\"if(event.key==='Enter')_icSubmit('{kb64}');if(event.key==='Escape')_icHide('{kb64}')\">"
                    f"<button onclick=\"_icSubmit('{kb64}')\" style='padding:4px 10px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.82em;' data-i18n='comments_add_btn'>Přidat</button>"
                    f"<button onclick=\"_icHide('{kb64}')\" style='padding:4px 8px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.82em;'>✕</button>"
                    f"</div><div id='ic-msg-{kb64}' style='font-size:.75em;min-height:14px;margin-top:3px;'></div></div>"
                )
                comment_btn = (
                    f"<i class='fa-regular fa-comment' title='Přidat komentář (inline)' data-i18n-title='sv_add_comment_inline' style='cursor:pointer;color:var(--text-muted);font-size:1.05em;margin-right:12px;transition:color .2s;' "
                    f"onmouseover=\"this.style.color='var(--accent)'\" onmouseout=\"this.style.color='var(--text-muted)'\" "
                    f"onclick=\"_icToggle('{kb64}')\"></i>"
                )
            else:
                comment_btn = ""
            # 136b: comments directly in the card, always visible and in their own colour —
            # hidden under a numbered badge they are easily overlooked.
            _all_comments = _comments_map.get(i.get('key') or '', [])
            _COMMENTS_SHOWN = 3
            comments_html = ""
            if _all_comments:
                _shown = _all_comments[-_COMMENTS_SHOWN:]
                _hidden = len(_all_comments) - len(_shown)
                _more = (
                    f"<div onclick=\"openIssueCommentsModal('{kb64}')\" "
                    f"style='cursor:pointer;font-size:.72em;color:#a78bfa;opacity:.85;margin-top:2px;'>"
                    f"+ {_hidden} <span data-i18n='sv_older_ellipsis'>starších…</span></div>"
                ) if _hidden > 0 else ""
                def _comment(c):
                    author = html.escape(c.get('author') or '?')
                    when = html.escape((c.get('created_at') or '')
                                      .replace('T', ' ').split('.')[0])
                    text = c.get('text') or ''
                    header_line = (f"<b style='color:#c4b5fd;'>{author}</b>"
                                f"<span style='color:var(--text-muted);font-size:.9em;'> {when}</span>")
                    # An analysis from the model has hundreds to thousands of characters. Printed
                    # whole it covered the card, so it is collapsed. The `data-group-key` key
                    # is not decoration: the list refresh every 3 s remembers the state
                    # exactly on these elements, otherwise it would close an expanded comment
                    # right away.
                    is_long = len(text) > 160
                    if not is_long:
                        return (f"<div style='margin-top:2px;'>{header_line}"
                                f"<span style='color:var(--text-main);'> — "
                                f"{html.escape(text)}</span></div>")
                    preview = html.escape(text[:110].replace('\n', ' ')) + '…'
                    kid = c.get('id') or (c.get('created_at') or '')
                    return (
                        f"<details data-group-key='cmt:{kb64}:{html.escape(str(kid))}' "
                        f"style='margin-top:2px;'>"
                        f"<summary style='cursor:pointer;list-style:none;'>{header_line}"
                        f"<span style='color:var(--text-muted);'> — {preview}</span>"
                        f"<span style='color:#a78bfa;font-size:.9em;'> <span data-i18n='sv_expand_paren'>(rozbalit)</span></span>"
                        f"</summary>"
                        f"<div style='color:var(--text-main);white-space:pre-wrap;"
                        f"margin:4px 0 2px 0;padding-left:6px;"
                        f"border-left:2px solid rgba(167,139,250,.4);'>"
                        f"{html.escape(text)}</div></details>"
                    )

                _items = "".join(_comment(c) for c in _shown)
                comments_html = (
                    f"<div style='margin-top:6px;padding:5px 9px;font-size:.8em;"
                    f"background:rgba(167,139,250,.10);border-left:3px solid #a78bfa;"
                    f"border-radius:0 4px 4px 0;'>"
                    f"<i class='fa-solid fa-comment-dots' style='color:#a78bfa;margin-right:5px;'></i>"
                    f"{_items}{_more}</div>"
                )

            blocks_html = ""
            _k = str(i.get('key') or '')
            if _k.startswith('AEGIS|') and '|sid:' in _k and (_aeg_blocks or _aeg_by_ip):
                from .. import aegis_block as _ab
                _bl = _ab.blocks_for_finding(_aeg_blocks, _aeg_by_ip, _k, i.get('last_line'))
                if _bl:
                    def _blk(b):
                        src = html.escape(b.get('source') or '')
                        when = (f"<span data-i18n='aeg_blk_card_until'>do</span> {html.escape(b['until'][:10])}"
                               if b.get('until') else "<span data-i18n='aeg_blk_forever'>trvale</span>")
                        return (f"<span style='white-space:nowrap;'><b class='aeg-mono'>{html.escape(b['ip'])}</b> "
                                f"<span style='color:var(--text-muted);'>({when} · "
                                f"<span data-i18n='aeg_blk_src_{src}'>{src}</span>)</span></span>")
                    blocks_html = (
                        "<div style='margin-top:6px;padding:4px 9px;font-size:.8em;"
                        "background:rgba(239,68,68,.10);border-left:3px solid var(--error);border-radius:0 4px 4px 0;'>"
                        "<i class='fa-solid fa-ban' style='color:var(--error);margin-right:5px;'></i>"
                        "<span data-i18n='aeg_blk_card'>Zablokováno</span>: "
                        + ", ".join(_blk(b) for b in _bl[:5])
                        + (f" +{len(_bl) - 5}" if len(_bl) > 5 else "") + "</div>")

            # A failed-logins finding whose main source the agent has banned says so (fail2ban jails, network-wide
            # where a jail has such an action); the ban is its own finding and was not visible here.
            if _k.endswith('|agent_security_auth_failures'):
                _ban_key = _k[:-len('agent_security_auth_failures')] + 'agent_security_auth_ban'
                _ban = next((x for x in all_active if x.get('key') == _ban_key), None)
                _ips = banned_sources(i.get('last_line'), (_ban or {}).get('last_line'))
                if _ips:
                    blocks_html = (
                        "<div style='margin-top:6px;padding:4px 9px;font-size:.8em;"
                        "background:rgba(239,68,68,.10);border-left:3px solid var(--error);border-radius:0 4px 4px 0;'>"
                        "<i class='fa-solid fa-ban' style='color:var(--error);margin-right:5px;'></i>"
                        "<span data-i18n='ban_blk_card'>Zablokováno ve fail2ban</span>: "
                        + ", ".join(f"<b class='aeg-mono'>{html.escape(x)}</b>" for x in _ips[:5]) + "</div>")

            # A Security Center finding opens the machine in the Security Center window.
            if _k.startswith('SECCENTER|') and len(_k.split('|')) == 3:
                _sc_host = _k.split('|')[1]
                _sc_arg = html.escape(json.dumps(_sc_host), quote=True)
                blocks_html = (
                    f"<div style='margin-top:6px;'><a class='btn btn-sm' onclick='openSecCenterHost({_sc_arg})'>"
                    f"<i class='fa-solid fa-shield-halved'></i> <span data-i18n='sc_open_host'>Otevřít v Security Center</span></a></div>")

            # 395: The card had eleven actions side by side, all with the same icon
            # and in no order — you could not tell what CHANGES the issue and what only shows.
            # The two most common stay inline (comment, analysis), the rest goes
            # into a menu split by what it does to the issue.
            def _mi(icon, label, onclick, color='var(--text-muted)', key=''):
                _k = f" data-i18n='{key}'" if key else ""
                return (f"<div class='issue-menu-item' onclick=\"_closeIssueMenus();{onclick}\">"
                        f"<i class='fa-solid {icon}' style='width:16px;color:{color};'></i>"
                        f"<span{_k}>{label}</span></div>")

            _is_admin = g.user_role in ['admin', 'superadmin']
            _groups = []

            # Resolving is the natural end of an incident, so it comes first
            # and is not hidden under "other". It differs from ignoring in that
            # if the problem persists, the detector opens the issue again.
            if _is_admin:
                _groups.append(('Vyřešit', 'sv_menu_resolve', [
                    _mi('fa-circle-check', 'Označit za vyřešené',
                        f"_resolveIssue('{kb64}')", 'var(--success)', 'sv_mark_resolved'),
                ]))

            _investigate = [_mi('fa-magnifying-glass', 'Podobné incidenty', f"_openSimilarModal('{kb64}')", key='sv_similar_incidents')]
            if g.user_role in ['admin', 'superadmin', 'viewer']:
                _investigate.insert(0, _mi('fa-list-ol', 'Žebřík zásahů', f"_openRemediationPlan('{kb64}')", key='sv_remediation_ladder'))
            if _is_admin:
                _investigate.append(_mi('fa-brain', 'Analyzovat s logy',
                                    f"_analyzeIssue('{kb64}')", 'var(--accent)', 'sv_analyze_with_logs'))
                _investigate.append(_mi('fa-stethoscope', 'Ověřit platnost',
                                    f"_recheckIssue('{kb64}');setTimeout(()=>refreshModalIssuesContent(false),1200);", key='sv_verify_validity'))
                _investigate.append(_mi('fa-link', 'Závislosti', f"_openDependsModal('{kb64}')", key='sv_dependencies'))
                if i.get('host'):
                    _investigate.append(_mi('fa-terminal', f"<span data-i18n='sv_ssh_to'>SSH na</span> {html.escape(i.get('host',''))}",
                                        f"_navPushIssues();closeIssuesModal();openSshModal('{html.escape(i.get('host',''))}')"))
            _groups.append(('Zjistit víc', 'sv_menu_investigate', _investigate))

            if _is_admin:
                _groups.append(('Upravit', 'sv_menu_edit', [
                    _mi('fa-tag', 'Přidat tag', f"_openTagModal('{kb64}')", key='tag_add'),
                    _mi('fa-circle-half-stroke', 'Barevný štítek', f"_lcToggle('{kb64}')", key='sv_color_label'),
                ]))
                _groups.append(('Přestat hlásit', 'sv_menu_stop_reporting', [
                    _mi('fa-eye-slash', 'Ignorovat natrvalo',
                        f"_ignoreIssue('{kb64}')", '#f59e0b', 'sv_ignore_permanently'),
                    _mi('fa-ban', 'Označit jako planý poplach',
                        f"_markFalsePositive('{kb64}')", '#fd7e14', 'sv_mark_false_alarm'),
                    _mi('fa-trash', 'Smazat záznam',
                        f"_deleteIssue('{kb64}')", 'var(--error)', 'sv_delete_record'),
                ]))

            _groups.append(('Ostatní', 'sv_menu_other', [
                _mi('fa-share-nodes', 'Sdílet', f"shareIssue({share_arg}, this)", key='sv_share'),
            ]))

            _menu_html = "".join(
                f"<div class='issue-menu-group' data-i18n='{gkey}'>{title}</div>" + "".join(items)
                for title, gkey, items in _groups if items
            )
            menu_btn = (
                f"<span class='issue-menu-wrap' style='position:relative;'>"
                f"<i class='fa-solid fa-ellipsis-vertical' title='Co s tím lze dělat' data-i18n-title='sv_issue_menu_title' "
                f"style='cursor:pointer;color:var(--text-muted);font-size:1.15em;padding:0 4px;' "
                f"onclick=\"_toggleIssueMenu(this)\"></i>"
                f"<div class='issue-menu' style='display:none;'>{_menu_html}</div></span>"
            )

            _sev_f = user_notify.derive_severity(i.get('channel_type') or i.get('_ch') or '', i.get('severity'), i.get('status'))
            # Left stripe = severity (previously the user label colour or the accent,
            # so the card did not show whether it was critical). The user
            # label stays as a dot.
            _lc_border = f"border-left:4px solid var(--sev-{_sev_f});"
            _sev_chip, _cat_chip = _card_chips(i, _sev_f)
            return f"""<div class="modal-content" data-issue-card="1" data-issue-key="{kb64}" data-ch="{html.escape(i.get('_ch') or '')}" data-sev="{_sev_f}" data-host="{html.escape(str(i.get('host') or '').lower())}" style='position:relative;background:rgba(255,255,255,0.02); border:1px solid var(--border); {_lc_border} padding:10px 12px; margin-bottom:6px; border-radius:4px;'>
                    <div class='issue-row-inner'>
                        <span class='issue-drag-handle' title='Přetáhnout' data-i18n-title='sv_drag' style='cursor:grab; color:var(--text-muted); font-size:1.1em; flex-shrink:0; padding:0 4px 0 0; user-select:none;'>⠿</span>
                        {label_dot}
                        <div class='issue-content-area'>
                            <small style='color:var(--text-muted); display:block; margin-bottom:3px;'>{_sev_chip}{_cat_chip}🕒 {ts} | <b>{plugin_origin}</b>{occ_badge}{stale_badge} <i class='fa-solid fa-bell' title='Nastavení notifikací' data-i18n-title='sv_notify_settings' style='cursor:pointer;font-size:.8em;opacity:.5;margin-left:3px;' onmouseover="this.style.opacity=1" onmouseout="this.style.opacity=.5" onclick="openNotifySettingsModal()"></i></small>
                            <span class='issue-msg' style='color:var(--text-main); font-size:0.93em; cursor:pointer;' title='395: Kliknutím rozbalit detail' data-i18n-title='sv_click_expand_detail' onclick="_toggleInlineDetail('{kb64}')"><b>{safe_host}</b>: {safe_msg}</span>
                            {tags_html}{dep_badge}{records_html}{blocks_html}{comments_html}
                            <div id='inline-detail-{kb64}' data-full-msg='{safe_msg_title}' data-first-seen='{html.escape(i.get('first_seen') or '')}' data-occ='{occ}' style='display:none; margin-top:8px; padding:10px; background:rgba(0,0,0,.15); border:1px solid var(--border); border-radius:5px; font-size:.85em;'></div>
                        </div>
                        <div class='issue-actions'>
                            <i class='fa-solid fa-up-right-from-square issue-detail-btn' role='button' tabindex='0' onclick="_openIssueDrawer('{kb64}')" title='Detail' data-i18n-title='inc_detail' style='cursor:pointer;color:var(--text-muted);margin-right:10px;'></i>{comment_btn}{fix_btn}{menu_btn}
                        </div>
                    </div>
                    {inline_comment}
                </div>"""

        # 2-level grouping: CLUSTER → DETECTOR for all channels.
        # Cluster: from the cluster field, the [CLUSTERNAME] prefix in last_line, or hostname rules.
        import re as _re_cluster
        from collections import defaultdict as _dd

        def _issue_cluster(i):
            # 1. explicit cluster field
            c = (i.get('cluster') or '').strip().upper()
            if c:
                return c
            # 2. [CLUSTERNAME] prefix in last_line
            ll = (i.get('last_line') or '').strip()
            m = _re_cluster.match(r'^\[([A-Z0-9_]+)\]', ll)
            if m:
                return m.group(1)
            # 3. configuration rules by hostname
            h = (i.get('host') or '').lower()
            from sentinel import config as _cfg
            for rule in (_cfg.HOST_CLUSTER_RULES or []):
                if rule.get('pattern', '') in h:
                    return rule.get('cluster', _cfg.DEFAULT_CLUSTER).upper()
            return _cfg.DEFAULT_CLUSTER.upper()

        def _plugin_label(raw):
            if not raw: return 'UNKNOWN'
            s = raw.upper()
            for pfx in ('DETECTOR_', 'AGENT_'):
                if s.startswith(pfx): s = s[len(pfx):]
            return s

        # --- RT: compact table (rt_view.py) ---
        if target_channel == 'rt':
            from .. import rt_view
            return rt_view.render(filtered, _render_issue_card)

        # --- Standard channels: group by CLUSTER → PLUGIN ---
        tree = _dd(lambda: _dd(list))
        for i in filtered:
            tree[_issue_cluster(i)][_plugin_label(i.get('plugin_name') or i.get('channel_type') or '')].append(i)

        html_out = ""
        for cluster, plugins in sorted(tree.items(), key=lambda x: -sum(len(v) for v in x[1].values())):
            total = sum(len(v) for v in plugins.values())

            inner_html = ""
            for plugin, items in sorted(plugins.items(), key=lambda x: -len(x[1])):
                cards = "".join(_render_issue_card(i) for i in items)
                hosts = sorted({(i.get('host') or '?') for i in items})
                hp = ", ".join(hosts[:5]) + (f" +{len(hosts)-5}" if len(hosts) > 5 else "")
                det_open = " open" if len(items) < 5 else ""
                inner_html += (
                    f"<details{det_open} data-group-key=\"{html.escape(cluster)}|{html.escape(plugin)}\" "
                    f"style='margin-bottom:6px;'>"
                    f"<summary style='cursor:pointer;padding:5px 10px;background:rgba(255,255,255,.02);"
                    f"border:1px solid var(--border);border-radius:4px;font-size:.83em;"
                    f"color:var(--text-muted);font-weight:600;list-style:none;display:flex;"
                    f"justify-content:space-between;align-items:center;'>"
                    f"<span><i class='fa-solid fa-layer-group' style='font-size:.85em;margin-right:5px;'></i>"
                    f"{html.escape(plugin)} <span style='font-weight:400;'>({len(items)})</span></span>"
                    f"<span style='font-size:.78em;opacity:.7;'>{html.escape(hp)}</span></summary>"
                    f"<div style='padding:6px 0 0 10px;'>{cards}</div></details>"
                )

            det_names = ", ".join(sorted(plugins.keys())[:5])
            html_out += (
                f"<details open data-group-key=\"{html.escape(cluster)}\" style='margin-bottom:10px;'>"
                f"<summary style='cursor:pointer;padding:8px 12px;background:rgba(255,255,255,.03);"
                f"border:1px solid var(--border);border-radius:4px;font-size:.88em;color:var(--accent);"
                f"font-weight:700;user-select:none;list-style:none;display:flex;"
                f"justify-content:space-between;align-items:center;'>"
                f"<span><i class='fa-solid fa-server'></i>&nbsp;{html.escape(cluster)} "
                f"<span style='color:var(--text-muted);font-weight:400;'>({total})</span></span>"
                f"<span style='color:var(--text-muted);font-size:.8em;font-weight:400;'>{html.escape(det_names)}</span>"
                f"</summary><div style='padding:8px 0 0 8px;'>{inner_html}</div></details>"
            )

        if target_channel == 'infra' and g.user_role in ['admin', 'superadmin']:
            html_out += "<div style='margin-top:10px; text-align:right;'><span style='color:var(--text-muted); font-size:0.8em; cursor:pointer; text-decoration:underline;' onclick=\"deleteAllInChannel();\" data-i18n='sv_delete_all'>smazat vše</span></div>"

        return html_out

    return generate_modal_issues_html
