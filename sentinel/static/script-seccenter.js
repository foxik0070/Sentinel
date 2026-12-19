// Window "Security Center": what is weak on every machine with an agent, and one window per machine with everything
// about it. Administrators only. Everything that comes from an agent is shown as text (escaped).

let _scData = null;
let _scTimer = null;
let _scFilter = '';
let _scQ = sessionStorage.getItem('sc_q') || '', _scLevel = sessionStorage.getItem('sc_level') || '', _scOs = sessionStorage.getItem('sc_os') || '', _scCluster = sessionStorage.getItem('sc_cluster') || '';      // filters survive closing the window
let _scGroup = false;
let _scSort = {key: 'score', dir: -1};
const _scSel = new Set();
let _scHost = null;          // detail of the open machine
let _scTab = 'overview';
let _scVul = _vxNew('fix');
let _scPkg = {q: '', key: 'name', dir: 1};
const _SC_FLAGS = ['uid0', 'kev', 'no_pw', 'empty_ssh', 'root_ssh', 'eol', 'critical_cve', 'no_firewall', 'eol_soon', 'pw_ssh', 'reboot', 'no_fail2ban'];
const _SC_SEVRANK = {critical: 4, high: 3, medium: 2, low: 1, unknown: 0};

function _scE(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
}
function _scJs(s) { return _scE(JSON.stringify(String(s == null ? '' : s))); }
function _scCsv(rows) {
    return rows.map(r => r.map(c => '"' + String(c == null ? '' : c).replace(/"/g, '""') + '"').join(',')).join('\r\n');
}
function _scDownload(name, text, mime) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type: mime || 'text/csv;charset=utf-8'}));
    a.download = name; document.body.appendChild(a); a.click(); a.remove();
}
function _scCopy(text) {
    if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
    else { const t = document.createElement('textarea'); t.value = text; document.body.appendChild(t); t.select(); try { document.execCommand('copy'); } catch (e) {} t.remove(); }
}
function _scMsg(box, text) { const m = document.getElementById(box); if (m) { m.textContent = text; m.style.display = text ? '' : 'none'; } }

// ── the list ───────────────────────────────────────────────────────────────────
function openSecCenter() {
    document.getElementById('seccenter-modal').style.display = 'flex';
    _scFilter = ''; _scSel.clear();
    _scLoad();
    if (_scTimer) clearInterval(_scTimer);
    _scTimer = setInterval(() => { if (!_scBusy()) _scLoad(); }, 30000);
}
function _scBusy() { return !!(document.getElementById('sc-act-modal') && document.getElementById('sc-act-modal').style.display === 'flex') || document.activeElement && document.activeElement.id === 'sc-q'; }
function closeSecCenter() {
    document.getElementById('seccenter-modal').style.display = 'none';
    if (_scTimer) { clearInterval(_scTimer); _scTimer = null; }
}
function openSecCenterHost(host) {          // also from a finding card: the list opens behind, the machine in front
    document.getElementById('seccenter-modal').style.display = 'flex';
    if (!_scData) _scLoad();
    _scOpenHost(host);
}

async function _scLoad() {
    const box = document.getElementById('sc-body');
    if (!box) return;
    try {
        const r = await fetch('/api/security_center');
        if (!r.ok) { box.textContent = t('sc_forbidden'); return; }
        _scData = await r.json();
    } catch (e) { box.textContent = t('sc_error'); return; }
    _scRender();
}

function _scOk(h) {
    if (_scFilter && !(h.flags || []).includes(_scFilter)) return false;
    if (_scLevel && h.level !== _scLevel) return false;
    if (_scOs && ((h.os || {}).id || '') !== _scOs) return false;
    if (_scCluster && (h.cluster || '') !== _scCluster) return false;
    if (_scQ) {
        const hay = (h.host + ' ' + ((h.os || {}).name || '') + ' ' + (h.cluster || '') + ' ' + (h.flags || []).map(f => t('sc_f_' + f)).join(' ')).toLowerCase();
        if (!_scQ.toLowerCase().split(/\s+/).filter(Boolean).every(w => hay.includes(w))) return false;
    }
    return true;
}
function _scKey(h, k) {
    const v = h.vulns || {};
    switch (k) {
        case 'host': return h.host.toLowerCase();
        case 'cluster': return (h.cluster || '').toLowerCase();
        case 'score': return h.score;
        case 'os': return (((h.os || {}).name) || '').toLowerCase();
        case 'eol': return {eol: 0, ending: 1, unknown: 2, supported: 3}[(h.os || {}).eol] ?? 2;
        case 'firewall': return h.firewall === 'none' ? 0 : 1;
        case 'f2b': return (h.fail2ban || {}).running ? 1 : 0;
        case 'vulns': return (v.kev || 0) * 100000 + (v.critical || 0);
        case 'flags': return (h.flags || []).length;
    }
    return 0;
}
function _scSortBy(k) { _scSort = {key: k, dir: _scSort.key === k ? -_scSort.dir : (k === 'host' || k === 'cluster' || k === 'os' ? 1 : -1)}; _scRender(); }
function _scSetFilter(f) { _scFilter = (_scFilter === f ? '' : f); _scRender(); }
function _scField(id, v) {
    if (id === 'Level') _scLevel = v; else if (id === 'Os') _scOs = v; else if (id === 'Cluster') _scCluster = v; else if (id === 'Group') _scGroup = !!v;
    _scRender();
}
function _scToggleSel(h, on) { if (on) _scSel.add(h); else _scSel.delete(h); _scRenderBar(); }
function _scSelAll(on) { _scRows().forEach(h => on ? _scSel.add(h.host) : _scSel.delete(h.host)); _scRender(); }
function _scRows() {
    const rows = (_scData.hosts || []).filter(_scOk);
    const k = _scSort.key, d = _scSort.dir;
    return rows.sort((a, b) => { const x = _scKey(a, k), y = _scKey(b, k); return (x < y ? -1 : x > y ? 1 : a.host < b.host ? -1 : 1) * d; });
}

function _scRender() {
    try { sessionStorage.setItem('sc_q', _scQ); sessionStorage.setItem('sc_level', _scLevel); sessionStorage.setItem('sc_os', _scOs); sessionStorage.setItem('sc_cluster', _scCluster); } catch (e) {}
    const box = document.getElementById('sc-body');
    const d = _scData;
    if (!box || !d) return;
    if (!d.hosts || !d.hosts.length) { box.innerHTML = '<div class="prop-empty">' + _scE(t('sc_none')) + '</div>'; return; }
    const lv = d.levels || {};
    const tiles = ['high', 'medium', 'low', 'ok'].map(k => '<div class="sc-tile sc-lv-' + k + (_scLevel === k ? ' sel' : '') + '" onclick="_scField(\'Level\', \'' + (_scLevel === k ? '' : k) + '\')"><b>' + (lv[k] || 0) + '</b><span>' + _scE(t('sc_lv_' + k)) + '</span></div>').join('');
    const chips = _SC_FLAGS.filter(f => (d.tiles || {})[f]).map(f =>
        '<button class="btn btn-sm sc-flag' + (_scFilter === f ? ' active' : '') + '" onclick="_scSetFilter(\'' + f + '\')" title="' + _scE(t('sc_h_' + f)) + '">' + _scE(t('sc_f_' + f)) + ' <b>' + d.tiles[f] + '</b></button>').join(' ');
    const oses = [...new Set((d.hosts || []).map(h => (h.os || {}).id).filter(Boolean))].sort();
    const clusters = [...new Set((d.hosts || []).map(h => h.cluster).filter(Boolean))].sort();
    const opt = (v, cur, label) => '<option value="' + _scE(v) + '"' + (v === cur ? ' selected' : '') + '>' + _scE(label) + '</option>';
    const keep = document.getElementById('sc-q');
    const tool = '<div class="sc-tools"><input id="sc-q" class="sc-q" type="search" placeholder="' + _scE(t('sc_search')) + '" value="' + _scE(_scQ) + '" oninput="_scQ=this.value;_scRenderKeepFocus()">' +
        '<select onchange="_scField(\'Level\', this.value)">' + opt('', _scLevel, t('sc_all_levels')) + ['high', 'medium', 'low', 'ok'].map(k => opt(k, _scLevel, t('sc_lv_' + k))).join('') + '</select>' +
        '<select onchange="_scField(\'Os\', this.value)">' + opt('', _scOs, t('sc_all_os')) + oses.map(o => opt(o, _scOs, o)).join('') + '</select>' +
        (clusters.length ? '<select onchange="_scField(\'Cluster\', this.value)">' + opt('', _scCluster, t('sc_all_clusters')) + clusters.map(o => opt(o, _scCluster, o)).join('') + '</select>' : '') +
        '<label class="sc-chk"><input type="checkbox"' + (_scGroup ? ' checked' : '') + ' onchange="_scField(\'Group\', this.checked)"> ' + _scE(t('sc_group')) + '</label>' +
        '<button class="btn btn-sm" onclick="_scExportCsv()">CSV</button><button class="btn btn-sm" onclick="_scReport()">' + _scE(t('sc_report')) + '</button></div>';
    const rows = _scRows();
    const th = (k, label) => '<th class="sc-th" onclick="_scSortBy(\'' + k + '\')">' + _scE(label) + (_scSort.key === k ? (_scSort.dir > 0 ? ' &#9650;' : ' &#9660;') : '') + '</th>';
    const allSel = rows.length && rows.every(h => _scSel.has(h.host));
    const yes = (b) => b ? '<span class="sc-ok">&#10003;</span>' : '<span class="sc-bad">&#10007;</span>';
    const eolChip = (o) => { const e = (o || {}).eol || 'unknown'; return '<span class="sc-eol sc-eol-' + _scE(e) + '" title="' + _scE((o || {}).eol_date || '') + '">' + _scE(t('sc_eol_' + e)) + '</span>'; };
    const row = (h) => {
        const ssh = h.ssh || {}, os = h.os || {}, v = h.vulns || {};
        return '<tr class="vuln-row" onclick="if(!event.target.closest(\'a,input,button,select\'))_scOpenHost(' + _scJs(h.host) + ')"><td><input type="checkbox" ' + (_scSel.has(h.host) ? 'checked ' : '') + 'onchange="_scToggleSel(' + _scJs(h.host) + ', this.checked)"></td>' +
            '<td><a class="sc-host" onclick="_scOpenHost(' + _scJs(h.host) + ')">' + _scE(h.host) + '</a></td>' + (clusters.length ? '<td>' + _scE(h.cluster || '') + '</td>' : '') +
            '<td><span class="vuln-chip sc-bg-' + _scE(h.level) + '">' + h.score + '</span></td><td>' + _scE(os.name || os.id || '') + ' ' + eolChip(os) + '</td><td>' +
            (h.firewall && h.firewall !== 'none' ? _scE(h.firewall) : yes(false)) + '</td><td>' + ((h.fail2ban || {}).running ? yes(true) + ' ' + ((h.fail2ban || {}).banned || 0) : yes(false)) + '</td><td>' +
            (ssh.permit_root_login ? 'root: ' + _scE(ssh.permit_root_login) + ' · pw: ' + _scE(ssh.password_auth) : '') + '</td><td>' +
            (v.kev ? '<span class="vuln-kev">KEV ' + v.kev + '</span> ' : '') + (v.critical ? '<span class="vuln-chip vuln-critical">' + v.critical + '</span>' : '') + '</td><td>' +
            (h.flags || []).map(f => '<span class="sc-fl" title="' + _scE(t('sc_h_' + f)) + '">' + _scE(t('sc_f_' + f)) + '</span>').join(' ') +
            (h.accepted && h.accepted.length ? ' <span class="sc-acc" title="' + _scE(t('sc_accepted')) + '">' + h.accepted.length + '&#10003;</span>' : '') + '</td></tr>';
    };
    const ncol = clusters.length ? 10 : 9;
    let body = '';
    if (_scGroup) {
        const groups = {};
        rows.forEach(h => (groups[h.cluster || '—'] = groups[h.cluster || '—'] || []).push(h));
        Object.keys(groups).sort().forEach(g => {
            const c = {high: 0, medium: 0, low: 0, ok: 0}; groups[g].forEach(h => c[h.level]++);
            body += '<tr class="sc-grp"><td colspan="' + ncol + '"><b>' + _scE(g) + '</b> &middot; ' + groups[g].length + ' ' + _scE(t('sc_machines')) + ' &middot; ' +
                ['high', 'medium', 'low', 'ok'].filter(k => c[k]).map(k => '<span class="vuln-chip sc-bg-' + k + '">' + c[k] + '</span>').join(' ') + '</td></tr>' + groups[g].map(row).join('');
        });
    } else body = rows.map(row).join('');
    box.innerHTML = '<div class="sc-tiles">' + tiles + '</div><div class="sc-flags">' + chips + '</div>' + tool + '<div id="sc-bar"></div>' +
        '<table class="vuln-tbl vuln-sticky"><thead><tr><th><input type="checkbox" ' + (allSel ? 'checked ' : '') + 'onchange="_scSelAll(this.checked)"></th>' + th('host', t('vuln_host')) + (clusters.length ? th('cluster', t('sc_cluster')) : '') + th('score', t('sc_risk')) + th('os', t('vuln_os')) +
        th('firewall', t('sc_firewall')) + th('f2b', 'fail2ban') + '<th>SSH</th>' + th('vulns', t('sc_vulns')) + th('flags', t('sc_flags')) + '</tr></thead><tbody>' + body + '</tbody></table>' +
        '<div class="prop-when">' + _scE(t('sc_shown').replace('{a}', rows.length).replace('{b}', d.hosts.length)) + '</div>' + _scAgentless(d);
    _scRenderBar();
}
function _scAgentless(d) {
    let rows = d.agentless || [];
    if (_scQ) { const w = _scQ.toLowerCase().split(/\s+/).filter(Boolean); rows = rows.filter(a => w.every(x => (a.name + ' ' + a.ip + ' ' + (a.risky || []).join(' ')).toLowerCase().includes(x))); }
    if (!rows.length) return '';
    return '<h4 style="margin-top:18px">' + _scE(t('sc_agentless')) + ' (' + rows.length + ')</h4><p class="prop-intro">' + _scE(t('sc_agentless_hint')) + '</p>' +
        '<table class="vuln-tbl"><thead><tr><th>' + _scE(t('vuln_host')) + '</th><th>IP</th><th>' + _scE(t('sc_state')) + '</th><th>' + _scE(t('sc_ports')) + '</th><th>' + _scE(t('sc_risky')) + '</th></tr></thead><tbody>' +
        rows.map(a => '<tr><td>' + _scE(a.name) + '</td><td>' + _scE(a.ip) + '</td><td>' + (a.up ? '<span class="sc-ok">' + _scE(t('sc_online')) + '</span>' : '<span class="sc-bad">' + _scE(t('sc_offline')) + '</span>' + (a.last_up ? ' <span class="prop-when">' + _scE(t('sc_last_up')) + ' ' + _scE(a.last_up.slice(0, 10)) + '</span>' : '')) + '</td><td>' +
            ((a.ports || []).map(p => '<span class="sc-fl" title="' + _scE(p.banner || '') + '">' + p.port + '</span>').join(' ') || (a.up ? _scE(t('sc_no_ports')) : '')) + '</td><td>' +
            (a.risky || []).map(r => '<span class="sc-fl sc-add">' + _scE(r) + '</span>').join(' ') + '</td></tr>').join('') + '</tbody></table>';
}
function _scRenderKeepFocus() {
    const pos = (document.getElementById('sc-q') || {}).selectionStart;
    _scRender();
    const q = document.getElementById('sc-q'); if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (e) {} }
}
function _scRenderBar() {
    const bar = document.getElementById('sc-bar');
    if (!bar) return;
    const n = _scSel.size;
    bar.innerHTML = n ? '<div class="sc-bulk"><b>' + n + '</b> ' + _scE(t('sc_selected')) + ' <button class="btn btn-sm" onclick="_scAct(\'accept\')">' + _scE(t('sc_accept')) + '</button> ' +
        '<button class="btn btn-sm" onclick="_scAct(\'ignore\')">' + _scE(t('sc_ignore')) + '</button> <button class="btn btn-sm" onclick="_scCopyFixes()">' + _scE(t('sc_copy_fixes')) + '</button> ' +
        '<button class="btn btn-sm" onclick="_scSel.clear();_scRender()">' + _scE(t('sc_clear')) + '</button></div>' : '';
}
function _scExportCsv() {
    const rows = _scRows();
    _scDownload('security-center.csv', _scCsv([['host', 'cluster', 'risk', 'level', 'os', 'eol', 'eol_date', 'firewall', 'fail2ban', 'ssh_root', 'ssh_password', 'kev', 'critical', 'weak_spots', 'accepted']].concat(rows.map(h => [h.host, h.cluster, h.score, h.level, (h.os || {}).name,
        (h.os || {}).eol, (h.os || {}).eol_date, h.firewall, (h.fail2ban || {}).running ? 'yes' : 'no', (h.ssh || {}).permit_root_login, (h.ssh || {}).password_auth, (h.vulns || {}).kev, (h.vulns || {}).critical, (h.flags || []).join(' '), (h.accepted || []).join(' ')]))));
}
function _scReport() {
    const rows = _scRows(), lv = (_scData || {}).levels || {};
    const w = window.open('', '_blank');
    if (!w) return;
    const e = _scE;
    w.document.write('<!doctype html><meta charset="utf-8"><title>Security Center</title><style>body{font:13px sans-serif;margin:24px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:4px 7px;text-align:left}th{background:#eee}.h{color:#b00}.m{color:#c60}.l{color:#970}</style>' +
        '<h2>Security Center</h2><p>' + e(new Date().toISOString().slice(0, 16).replace('T', ' ')) + ' &middot; ' + rows.length + ' ' + e(t('sc_machines')) + ' &middot; ' + ['high', 'medium', 'low', 'ok'].map(k => e(t('sc_lv_' + k)) + ': ' + (lv[k] || 0)).join(', ') + '</p>' +
        '<table><tr><th>' + e(t('vuln_host')) + '</th><th>' + e(t('sc_risk')) + '</th><th>' + e(t('vuln_os')) + '</th><th>' + e(t('sc_flags')) + '</th></tr>' +
        rows.map(h => '<tr><td>' + e(h.host) + '</td><td class="' + e(h.level[0]) + '">' + h.score + ' (' + e(t('sc_lv_' + h.level)) + ')</td><td>' + e(((h.os || {}).name || '') + ' ' + t('sc_eol_' + ((h.os || {}).eol || 'unknown'))) + '</td><td>' + (h.flags || []).map(f => e(t('sc_f_' + f))).join(', ') + '</td></tr>').join('') + '</table>');
    w.document.close();
    setTimeout(() => { try { w.print(); } catch (x) {} }, 400);
}
function _scCopyFixes() {
    const sel = (_scData.hosts || []).filter(h => _scSel.has(h.host));
    _scCopy(sel.map(h => '# ' + h.host + ': ' + (h.flags || []).map(f => t('sc_f_' + f)).join(', ')).join('\n') + '\n');
    _scMsgBar(t('sc_copied'));
}
function _scMsgBar(text) { const b = document.getElementById('sc-bar'); if (b) b.insertAdjacentHTML('beforeend', ' <span class="prop-when">' + _scE(text) + '</span>'); }

// ── bulk actions: accept a risk / ignore the finding ───────────────────────────
function _scAct(kind) {
    const flags = [...new Set((_scData.hosts || []).filter(h => _scSel.has(h.host)).flatMap(h => h.flags || []))];
    if (!flags.length) { _scMsgBar(t('sc_nothing')); return; }
    let m = document.getElementById('sc-act-modal');
    if (!m) { m = document.createElement('div'); m.id = 'sc-act-modal'; m.className = 'modal-overlay'; m.setAttribute('role', 'dialog'); document.body.appendChild(m); }
    m.style.display = 'flex'; m.style.zIndex = 1500;
    m.innerHTML = '<div class="modal" style="width:480px;max-width:95%;"><div class="modal-header"><span>' + _scE(t(kind === 'accept' ? 'sc_accept' : 'sc_ignore')) + ' (' + _scSel.size + ')</span>' +
        '<i class="fa-solid fa-times" style="cursor:pointer" onclick="_scActClose()"></i></div><div class="modal-body">' +
        '<p class="prop-intro">' + _scE(t(kind === 'accept' ? 'sc_accept_hint' : 'sc_ignore_hint')) + '</p>' +
        '<label>' + _scE(t('sc_weak_spot')) + '<br><select id="sc-act-flag" style="width:100%">' + flags.map(f => '<option value="' + _scE(f) + '">' + _scE(t('sc_f_' + f)) + '</option>').join('') + '</select></label>' +
        (kind === 'accept' ? '<br><label>' + _scE(t('sc_note')) + '<br><input id="sc-act-note" type="text" maxlength="300" style="width:100%"></label><br><label>' + _scE(t('sc_days')) + '<br><input id="sc-act-days" type="number" min="0" max="3650" value="90" style="width:120px"> <span class="prop-when">' + _scE(t('sc_days_hint')) + '</span></label>' : '') +
        '<div id="sc-act-msg" class="prop-result" style="display:none;margin-top:8px;"></div><div style="margin-top:12px;display:flex;gap:8px;"><button class="btn btn-sm" onclick="_scActRun(\'' + kind + '\')">' + _scE(t('sc_do')) + '</button><button class="btn btn-sm" onclick="_scActClose()">' + _scE(t('close')) + '</button></div></div></div>';
}
function _scActClose() { const m = document.getElementById('sc-act-modal'); if (m) m.style.display = 'none'; }
async function _scActRun(kind) {
    const flag = document.getElementById('sc-act-flag').value;
    const hosts = [..._scSel].filter(h => ((_scData.hosts.find(x => x.host === h) || {}).flags || []).includes(flag));
    let ok = 0;
    if (kind === 'accept') {
        const note = (document.getElementById('sc-act-note').value || '').trim();
        if (!note) { _scMsg('sc-act-msg', t('sc_note_required')); return; }
        const r = await fetch('/api/security_center/accept', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({hosts, flag, note, days: parseInt(document.getElementById('sc-act-days').value || '0', 10)})});
        if (r.ok) ok = (await r.json()).accepted || 0; else { _scMsg('sc-act-msg', t('sc_error')); return; }
    } else {
        for (const h of hosts) {
            const key = btoa('SECCENTER|' + h + '|' + flag);
            const r = await fetch('/api/issues/' + encodeURIComponent(key) + '/ignore', {method: 'POST'});
            if (r.ok) ok++;
        }
    }
    _scActClose(); _scSel.clear(); await _scLoad(); _scMsgBar(t('sc_done').replace('{n}', ok));
}

// ── one machine ────────────────────────────────────────────────────────────────
async function _scOpenHost(host) {
    let m = document.getElementById('sc-host-modal');
    if (!m) { m = document.createElement('div'); m.id = 'sc-host-modal'; m.className = 'modal-overlay'; m.setAttribute('role', 'dialog'); m.onclick = ev => { if (ev.target === m) _scCloseHost(); }; document.body.appendChild(m); }
    m.style.display = 'flex'; m.style.zIndex = 1400;
    m.innerHTML = '<div class="modal" style="width:1100px;max-width:97%;display:flex;flex-direction:column;max-height:90vh;"><div class="modal-body">' + _scE(t('sc_loading')) + '</div></div>';
    let d;
    try {
        const r = await fetch('/api/security_center/host/' + encodeURIComponent(host));
        if (!r.ok) { m.querySelector('.modal-body').textContent = t(r.status === 404 ? 'sc_no_posture' : 'sc_forbidden'); return; }
        d = await r.json();
    } catch (e) { m.querySelector('.modal-body').textContent = t('sc_error'); return; }
    _scHost = d; _scTab = 'overview'; _scVul = _vxNew('fix'); _scPkg = {q: '', key: 'name', dir: 1};
    _scRenderHost();
}
function _scCloseHost() { const m = document.getElementById('sc-host-modal'); if (m) m.style.display = 'none'; }
function _scTabTo(k) { _scTab = k; _scRenderHost(); }
function _scRenderHost() {
    const m = document.getElementById('sc-host-modal'), d = _scHost;
    if (!m || !d) return;
    const tabs = ['overview', 'vulns', 'packages', 'history', 'ai'];
    m.innerHTML = '<div class="modal" style="width:1100px;max-width:97%;display:flex;flex-direction:column;max-height:90vh;"><div class="modal-header"><span><i class="fa-solid fa-server" style="color:var(--accent)"></i> <b>' + _scE(d.host) +
        '</b> <span class="vuln-chip sc-bg-' + _scE(d.level) + '">' + d.score + '</span> ' + _scE(t('sc_lv_' + d.level)) + (d.cluster ? ' &middot; ' + _scE(d.cluster) : '') + ' <span class="prop-when">' + _scE(t('sc_updated')) + ' ' + _scE(d.updated) + '</span></span>' +
        '<span><button class="btn btn-sm" onclick="_scCopy(_scSummary())">' + _scE(t('sc_copy_summary')) + '</button> <i class="fa-solid fa-times" style="cursor:pointer;margin-left:10px" onclick="_scCloseHost()"></i></span></div>' +
        '<div class="sc-tabs">' + tabs.map(k => '<button class="btn btn-sm sc-tab' + (_scTab === k ? ' active' : '') + '" onclick="_scTabTo(\'' + k + '\')">' + _scE(t('sc_tab_' + k)) + (k === 'vulns' ? ' (' + d.vulns.length + ')' : k === 'packages' ? ' (' + d.packages.length + ')' : '') + '</button>').join('') + '</div>' +
        '<div class="modal-body" style="overflow:auto;" id="sc-host-body"></div></div>';
    ({overview: _scTabOverview, vulns: _scTabVulns, packages: _scTabPackages, history: _scTabHistory, ai: _scTabAi}[_scTab])(document.getElementById('sc-host-body'));
}
function _scSummary() {
    const d = _scHost, p = d.posture || {}, os = p.os || {};
    return [d.host + ' (' + d.cluster + ')', 'risk ' + d.score + ' ' + d.level, 'OS: ' + os.name + ' (' + os.eol + ' ' + (os.eol_date || '') + ')', 'kernel: ' + p.kernel, 'firewall: ' + p.firewall,
        'weak: ' + (d.flags || []).map(f => t('sc_f_' + f)).join(', ')].join('\n');
}
function _scKv(k, v) { return '<tr><th>' + _scE(k) + '</th><td>' + v + '</td></tr>'; }
function _scTabOverview(box) {
    const d = _scHost, p = d.posture || {}, os = p.os || {}, ssh = p.ssh || {}, f2b = p.fail2ban || {}, acc = p.accounts || {};
    const up = p.uptime_s != null ? Math.floor(p.uptime_s / 86400) + ' d ' + Math.floor((p.uptime_s % 86400) / 3600) + ' h' : '';
    const facts = '<table class="vuln-tbl sc-kv"><tbody>' + _scKv(t('vuln_os'), _scE(os.name || '') + ' <span class="sc-eol sc-eol-' + _scE(os.eol || 'unknown') + '">' + _scE(t('sc_eol_' + (os.eol || 'unknown'))) + '</span> ' + _scE(os.eol_date || '')) +
        _scKv(t('sc_kernel'), _scE(p.kernel || '')) + _scKv(t('sc_uptime'), _scE(up)) + _scKv(t('sc_reboot'), _scE(p.reboot_required == null ? '?' : (p.reboot_required ? t('yes') || 'yes' : 'no'))) +
        _scKv(t('sc_firewall'), _scE(p.firewall || '')) + _scKv('fail2ban', f2b.running ? _scE(f2b.jails + ' jails, ' + f2b.banned + ' ' + t('sc_banned')) : '<span class="sc-bad">' + _scE(t('sc_off')) + '</span>') +
        _scKv('SSH', _scE('PermitRootLogin ' + (ssh.permit_root_login || '?') + ' · PasswordAuthentication ' + (ssh.password_auth || '?') + ' · EmptyPasswords ' + (ssh.empty_passwords || '?') + ' · port ' + (ssh.port || '?'))) +
        _scKv(t('sc_accounts'), _scE((acc.no_password || []).length ? t('sc_no_pw_accounts') + ': ' + acc.no_password.join(', ') : t('sc_none_found')) + (acc.uid0 && acc.uid0.length ? ' &middot; UID 0: ' + _scE(acc.uid0.join(', ')) : '')) +
        _scKv(t('sc_vulns'), (d.vulns.filter(v => v.kev).length ? '<span class="vuln-kev">KEV ' + d.vulns.filter(v => v.kev).length + '</span> ' : '') + _scE(d.vulns.filter(v => v.fixed).length + ' ' + t('vuln_f_fix').toLowerCase() + ' / ' + d.vulns.length)) + '</tbody></table>';
    const weak = (d.flags || []).map(f => {
        const cmds = (d.fixes || {})[f] || [];
        return '<div class="sc-weak"><div><b>' + _scE(t('sc_f_' + f)) + '</b> <span class="prop-when">' + _scE(t('sc_h_' + f)) + '</span></div>' +
            '<div class="prop-intro">' + _scE(t('sc_why_' + f)) + '</div>' + (cmds.length ? '<pre class="sc-cmd">' + _scE(cmds.join('\n')) + '</pre><button class="btn btn-sm" onclick="_scCopy(' + _scJs(cmds.join('\n')) + ')">' + _scE(t('sc_copy')) + '</button> ' : '') +
            '<button class="btn btn-sm" onclick="_scAcceptOne(' + _scJs(f) + ')">' + _scE(t('sc_accept')) + '</button></div>';
    }).join('') || '<div class="prop-empty">' + _scE(t('sc_nothing_weak')) + '</div>';
    const accd = Object.keys(d.accepted || {}).map(f => '<div class="sc-weak sc-weak-acc"><b>' + _scE(t('sc_f_' + f)) + '</b> &middot; ' + _scE(t('sc_accepted')) + ': ' + _scE(d.accepted[f].note) + ' <span class="prop-when">' + _scE(d.accepted[f].by) + (d.accepted[f].until ? ' &middot; ' + _scE(t('sc_until')) + ' ' + _scE(d.accepted[f].until) : '') + '</span> <button class="btn btn-sm" onclick="_scRevoke(' + _scJs(f) + ')">' + _scE(t('sc_revoke')) + '</button></div>').join('');
    box.innerHTML = '<div class="sc-two"><div>' + facts + '</div><div><h4>' + _scE(t('sc_weak_spots')) + '</h4>' + weak + accd + '</div></div>';
}
function _scAcceptOne(flag) {
    _scSel.clear(); _scSel.add(_scHost.host);
    if (!_scData.hosts.find(h => h.host === _scHost.host)) _scData.hosts.push({host: _scHost.host, flags: _scHost.flags});
    _scAct('accept');
    setTimeout(() => { const s = document.getElementById('sc-act-flag'); if (s) s.value = flag; }, 0);
}
async function _scRevoke(flag) {
    const r = await fetch('/api/security_center/revoke', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host: _scHost.host, flag})});
    if (r.ok) { _scOpenHost(_scHost.host); _scLoad(); }
}

// vulnerabilities tab: the same view as the Vulnerabilities window (script-cve.js)
function _scTabVulns(box) {
    _vxRegister('sc', _scVul, () => _scHost.vulns, () => _vxDraw('sc', document.getElementById('sc-vul-res')),
        () => _vxCsv(_scHost.host, _vxSorted(_vxFilter(_scHost.vulns, _scVul), _scVul)), null);
    box.innerHTML = '<div id="sc-vul-res"></div>';
    _vxDraw('sc', document.getElementById('sc-vul-res'));
}

// packages tab
function _scPkgSet(v) { _scPkg.q = v; _scTabPackages(document.getElementById('sc-host-body'), true); }
function _scPkgSort(k) { _scPkg = Object.assign(_scPkg, {key: k, dir: _scPkg.key === k ? -_scPkg.dir : 1}); _scTabPackages(document.getElementById('sc-host-body'), true); }
function _scTabPackages(box, keep) {
    const q = _scPkg.q.toLowerCase();
    const rows = _scHost.packages.filter(p => !q || (p.name + ' ' + p.version + ' ' + p.source).toLowerCase().includes(q)).sort((a, b) => (a[_scPkg.key] < b[_scPkg.key] ? -1 : a[_scPkg.key] > b[_scPkg.key] ? 1 : 0) * _scPkg.dir);
    const th = (k, l) => '<th class="sc-th" onclick="_scPkgSort(\'' + k + '\')">' + _scE(l) + (_scPkg.key === k ? (_scPkg.dir > 0 ? ' &#9650;' : ' &#9660;') : '') + '</th>';
    const tbl = '<table class="vuln-tbl"><thead><tr>' + th('name', t('vuln_package')) + th('version', t('sc_version')) + th('arch', t('sc_arch')) + th('source', t('sc_source')) + '</tr></thead><tbody>' +
        rows.slice(0, 500).map(p => '<tr><td>' + _scE(p.name) + '</td><td>' + _scE(p.version) + '</td><td>' + _scE(p.arch) + '</td><td>' + _scE(p.source) + '</td></tr>').join('') + '</tbody></table><div class="prop-when">' + _scE(t('vuln_shown').replace('{a}', Math.min(rows.length, 500)).replace('{b}', rows.length).replace('{c}', _scHost.packages.length)) + '</div>';
    if (keep && document.getElementById('sc-pkg-res')) { document.getElementById('sc-pkg-res').innerHTML = tbl; return; }
    box.innerHTML = '<div class="sc-tools"><input class="sc-q" type="search" placeholder="' + _scE(t('sc_search_pkg')) + '" value="' + _scE(_scPkg.q) + '" oninput="_scPkgSet(this.value)"><button class="btn btn-sm" onclick="_scPkgCsv()">CSV</button></div><div id="sc-pkg-res">' + tbl + '</div>';
}
function _scPkgCsv() { _scDownload(_scHost.host + '-packages.csv', _scCsv([['name', 'version', 'arch', 'source']].concat(_scHost.packages.map(p => [p.name, p.version, p.arch, p.source])))); }

// findings and history tab
function _scTabHistory(box) {
    const d = _scHost;
    const fnd = d.findings.map(f => '<tr><td>' + _scE(f.state === 'active' ? t('sc_f_active') : t('sc_f_resolved')) + '</td><td>' + _scE(f.channel) + '</td><td>' + _scE(f.text) + '</td><td>' + _scE((f.resolved_at || f.since || '').slice(0, 16).replace('T', ' ')) + '</td></tr>').join('');
    const hist = d.history.map(h => '<tr><td>' + _scE((h.ts || '').slice(0, 16).replace('T', ' ')) + '</td><td>' + h.added.map(f => '<span class="sc-fl sc-add">+ ' + _scE(t('sc_f_' + f)) + '</span>').join(' ') + ' ' + h.removed.map(f => '<span class="sc-fl sc-rm">&minus; ' + _scE(t('sc_f_' + f)) + '</span>').join(' ') + '</td></tr>').join('');
    box.innerHTML = '<div class="sc-two"><div><h4>' + _scE(t('sc_findings')) + '</h4><table class="vuln-tbl"><thead><tr><th>' + _scE(t('sc_state')) + '</th><th>' + _scE(t('sc_channel')) + '</th><th>' + _scE(t('sc_text')) + '</th><th>' + _scE(t('sc_when')) + '</th></tr></thead><tbody>' + (fnd || '<tr><td colspan="4">' + _scE(t('vuln_none_host')) + '</td></tr>') + '</tbody></table></div>' +
        '<div><h4>' + _scE(t('sc_timeline')) + '</h4><table class="vuln-tbl"><tbody>' + (hist || '<tr><td>' + _scE(t('vuln_none_host')) + '</td></tr>') + '</tbody></table></div></div>';
}

// AI tab
function _scTabAi(box) {
    box.innerHTML = '<p class="prop-intro">' + _scE(t('sc_ai_intro')) + '</p><button class="btn btn-sm" id="sc-ai-btn" onclick="_scAnalyze()">' + _scE(t('sc_ai_run')) + '</button><div id="sc-ai-out" class="sc-ai-out"></div>';
    if (_scHost._ai) document.getElementById('sc-ai-out').textContent = _scHost._ai;
}
async function _scAnalyze() {
    const out = document.getElementById('sc-ai-out'), btn = document.getElementById('sc-ai-btn');
    out.textContent = t('sc_ai_wait'); btn.disabled = true;
    try {
        const r = await fetch('/api/security_center/host/' + encodeURIComponent(_scHost.host) + '/analyze', {method: 'POST'});
        const j = await r.json().catch(() => ({}));
        _scHost._ai = r.ok ? j.reply : (j.error || t('sc_error'));
        out.textContent = _scHost._ai;
    } catch (e) { out.textContent = t('sc_error'); }
    btn.disabled = false;
}
