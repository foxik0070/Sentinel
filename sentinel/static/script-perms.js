// Editor of permissions and machine scope of one user (superadmin; permissions.py, /api/users/perms).
// Everything shown comes from the API or the user list and is escaped.

function _pmE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }
let _pmData = null, _pmUser = null;

async function openUserPerms(username) {
    let m = document.getElementById('perms-modal');
    if (!m) { m = document.createElement('div'); m.id = 'perms-modal'; m.className = 'modal-overlay'; m.setAttribute('role', 'dialog'); m.onclick = ev => { if (ev.target === m) closeUserPerms(); }; document.body.appendChild(m); }
    m.style.display = 'flex'; m.style.zIndex = 1500;
    m.innerHTML = '<div class="modal" style="width:620px;max-width:96%;"><div class="modal-body">' + _pmE(t('cve_loading')) + '</div></div>';
    try {
        const r = await fetch('/api/users/perms');
        if (!r.ok) { m.querySelector('.modal-body').textContent = t('au_forbidden'); return; }
        _pmData = await r.json();
    } catch (e) { m.querySelector('.modal-body').textContent = t('au_error'); return; }
    _pmUser = _pmData.users.find(u => u.username === username) || {username: username, role: 'viewer', row: null, restrictable: true};
    _pmRender();
}
function closeUserPerms() { const m = document.getElementById('perms-modal'); if (m) m.style.display = 'none'; }

function _pmRender() {
    const m = document.getElementById('perms-modal'), u = _pmUser, d = _pmData, row = u.row;
    const have = new Set(row ? row.perms : []);
    const status = !d.enabled ? '<div class="vu-hint">' + _pmE(t(d.complete ? 'pm_off' : 'pm_incomplete')) + '</div>' : '';
    const legacy = !row ? '<div class="prop-when">' + _pmE(t('pm_legacy')) + '</div>' : '';
    const sets = Object.keys(d.sets).map(k => '<button class="btn btn-sm" onclick="_pmSet(' + _pmE(JSON.stringify(k)) + ')">' + _pmE(t('pm_set_' + k)) + '</button>').join(' ');
    m.innerHTML = '<div class="modal" style="width:620px;max-width:96%;display:flex;flex-direction:column;max-height:90vh;"><div class="modal-header"><span><i class="fa-solid fa-user-lock" style="color:var(--accent);"></i> ' + _pmE(t('pm_heading')) + ': ' + _pmE(u.username) + ' <span class="prop-when">' + _pmE(u.role) + '</span></span>' +
        '<i class="fa-solid fa-times" style="cursor:pointer" onclick="closeUserPerms()"></i></div><div class="modal-body" style="overflow:auto;">' + status +
        (u.restrictable ? legacy + '<p class="prop-intro">' + _pmE(t('pm_intro')) + '</p><div class="sc-tools">' + sets + '</div>' +
            '<div class="pm-grid">' + d.perms.map(p => '<label class="sc-chk"><input type="checkbox" class="pm-chk" value="' + _pmE(p) + '"' + (have.has(p) ? ' checked' : '') + '> <b>' + _pmE(t('pm_p_' + p)) + '</b></label>').join('') + '</div>' +
            '<h4>' + _pmE(t('pm_scope')) + '</h4><textarea id="pm-scope" rows="4" style="width:100%" placeholder="login*&#10;cluster:alpha">' + _pmE(row ? row.scope.join('\n') : '') + '</textarea>' +
            '<div class="prop-when">' + _pmE(t(u.role === 'admin' ? 'pm_scope_hint_admin' : 'pm_scope_hint')) + '</div><div id="pm-msg" class="prop-result" style="display:none"></div>' +
            '<div class="sc-tools"><button class="btn btn-sm" onclick="_pmSave()">' + _pmE(t('pm_save')) + '</button> <button class="btn btn-sm" onclick="_pmReset()">' + _pmE(t('pm_reset')) + '</button></div>'
          : '<p class="prop-intro">' + _pmE(t('pm_super')) + '</p>') + '</div></div>';
}
function _pmSet(name) { const p = new Set(_pmData.sets[name] || []); document.querySelectorAll('.pm-chk').forEach(c => c.checked = p.has(c.value)); }
function _pmMsg(text, ok) { const m = document.getElementById('pm-msg'); m.style.display = ''; m.style.color = ok ? '#2ea043' : '#f85149'; m.textContent = text; }
async function _pmSave() {
    const perms = [...document.querySelectorAll('.pm-chk')].filter(c => c.checked).map(c => c.value);
    const scope = document.getElementById('pm-scope').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const r = await fetch('/api/users/perms', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({username: _pmUser.username, perms, scope})});
    const j = await r.json();
    if (j.status === 'ok') { _pmUser.row = {perms: j.perms, scope: j.scope}; _pmMsg(t('pm_saved'), true); } else _pmMsg(j.message || t('au_error'), false);
}
async function _pmReset() {
    if (!confirm(t('pm_reset_confirm'))) return;
    await fetch('/api/users/perms/' + encodeURIComponent(_pmUser.username), {method: 'DELETE'});
    _pmUser.row = null; _pmRender();
}


// ── the menu shows only what the person may use ─────────────────────────────────────────
// function name (and its argument) -> [permission needed, closed to a machine scope]. What is not listed is left as the template made it.
const _ACCESS_MENU = {
    'openIncidents': ['incidents.read', false], "openIssuesModal('infra')": ['incidents.read', false], "openIssuesModal('agent')": ['incidents.read', false],
    "openIssuesModal('security')": ['incidents.read', false], "openIssuesModal('root')": ['root', false], "openIssuesModal('rt')": [null, true],
    "openIssuesModal('root_audit')": ['root', false], 'openIgnoredModal': ['incidents.read', false],
    'openSecCenter': ['vulns', false], 'openVulns': ['vulns', false], 'openAegis': ['infra', true], 'openOverwatch': ['infra', false],
    'openAgentManager': ['agents', false], 'openAiSessions': ['root', false], 'openDashboard': ['overview', false],
    'openForensics': ['forensics', true], 'openProposals': ['reactions', true], 'openPendingActionsModal': ['reactions', true],
    'openPredictions': ['reports', true], 'openReportModal': ['reports', true], 'openAutonomy': [null, true], 'openToolsModal': [null, true],
    'openBackups': [null, true], 'openAudit': [null, true], 'openSysInfoModal': [null, true], 'openLogViewer': [null, true], 'openLogGroups': [null, true],
};
function applyAccessMenu() {
    const a = window.USER_ACCESS;
    if (!a || !a.restricted) return;
    const has = p => !p || a.perms === null || a.perms.indexOf(p) >= 0;
    document.querySelectorAll('.tool-btn[onclick]').forEach(b => {
        const m = (b.getAttribute('onclick') || '').match(/^(\w+)\(([^)]*)\)/);
        if (!m) return;
        const rule = _ACCESS_MENU[m[2] ? m[1] + '(' + m[2] + ')' : m[1]] || _ACCESS_MENU[m[1]];
        if (!rule) return;
        if (!has(rule[0]) || (rule[1] && a.scoped)) b.style.display = 'none';
    });
    document.querySelectorAll('details.qa-group').forEach(g => {                 // a group with nothing left disappears
        if (![...g.querySelectorAll('.tool-btn')].some(b => b.style.display !== 'none')) g.style.display = 'none';
    });
    if (!has('ai') || a.scoped) document.body.classList.add('no-ai-chat');          // the chat reads all the data: closed to a machine scope
}
document.addEventListener('DOMContentLoaded', applyAccessMenu);
