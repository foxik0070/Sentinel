// Window "Reactions waiting for approval": what agents propose to do (end processes, ban addresses) and an
// administrator decides. The agent holds the plan; approving only tells it to run the one it proposed
// (routes/agents.py, agent_proposals.py). Everything that comes from an agent is shown as text.

let _propTimer = null;
let _propFilter = 'pending';

function _propE(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
}

function _propJs(s) {                      // an argument for onclick="fn(...)", see _aegJs
    return _propE(JSON.stringify(String(s == null ? '' : s)));
}

function openProposals() {
    document.getElementById('proposals-modal').style.display = 'flex';
    _propLoad();
    if (_propTimer) clearInterval(_propTimer);
    _propTimer = setInterval(_propLoad, 10000);
}

function closeProposals() {
    document.getElementById('proposals-modal').style.display = 'none';
    if (_propTimer) { clearInterval(_propTimer); _propTimer = null; }
}

function _propSetFilter(f) {
    _propFilter = f;
    document.querySelectorAll('#proposals-modal .prop-f').forEach(b => b.classList.toggle('active', b.dataset.f === f));
    if (r.ok) { const box = document.getElementById('prop-msg'); if (box) box.style.display = 'none'; }
    _propLoad();
}

function _propStepText(st) {
    // one line per step, from plain data fields only
    const bits = [];
    if (st.step) bits.push(st.step);
    if (st.user) bits.push((t('prop_user') || 'user') + ' ' + st.user);
    if (st.tool) bits.push(st.tool);
    if (st.pid) bits.push('pid ' + st.pid);
    if (Array.isArray(st.ips) && st.ips.length) bits.push(st.ips.join(', '));
    if (Array.isArray(st.files) && st.files.length) bits.push(st.files.join(', '));
    return bits.join(' · ');
}

async function _propLoad() {
    const box = document.getElementById('prop-list');
    if (!box) return;
    let data;
    try {
        const r = await fetch('/api/agent_proposals' + (_propFilter === 'all' ? '' : '?status=' + encodeURIComponent(_propFilter)));
        if (!r.ok) { box.textContent = t('prop_forbidden') || 'Not allowed'; return; }
        data = await r.json();
    } catch (e) { box.textContent = t('prop_error') || 'Error'; return; }
    const rows = data.proposals || [];
    if (!rows.length) { box.innerHTML = '<div class="prop-empty">' + _propE(t('prop_none')) + '</div>'; return; }
    box.innerHTML = rows.map(p => {
        const steps = (p.steps || []).map(s => '<li>' + _propE(_propStepText(s)) + '</li>').join('');
        const pending = p.status === 'pending';
        const acts = pending
            ? '<button class="btn btn-sm" onclick="_propDecide(' + _propJs(p.host) + ',' + _propJs(p.id) + ',\'approve\')"><i class="fa-solid fa-check"></i> ' + _propE(t('prop_approve')) + '</button> '
              + '<button class="btn btn-sm" onclick="_propDecide(' + _propJs(p.host) + ',' + _propJs(p.id) + ',\'reject\')"><i class="fa-solid fa-xmark"></i> ' + _propE(t('prop_reject')) + '</button>'
            : '<span class="prop-st prop-st-' + _propE(p.status) + '">' + _propE(t('prop_st_' + p.status) || p.status) + '</span>'
              + (p.decided_by ? ' <span class="prop-by">' + _propE(p.decided_by) + '</span>' : '');
        return '<div class="prop-card">'
            + '<div class="prop-head"><b>' + _propE(p.host) + '</b> <span class="prop-trig">' + _propE(p.trigger) + '</span>'
            + ' <span class="prop-when">' + _propE((p.created_at || '').replace('T', ' ').slice(0, 16)) + ' UTC</span></div>'
            + '<ul class="prop-steps">' + (steps || '<li>' + _propE(t('prop_nodetail')) + '</li>') + '</ul>'
            + (p.result ? '<div class="prop-result">' + _propE(p.result) + '</div>' : '')
            + '<div class="prop-acts">' + acts + '</div></div>';
    }).join('');
}

async function _propDecide(host, id, decision) {
    if (!confirm(t(decision === 'approve' ? 'prop_confirm_approve' : 'prop_confirm_reject'))) return;
    const r = await fetch('/api/agent_proposals/' + encodeURIComponent(host) + '/' + encodeURIComponent(id) + '/' + decision, {method: 'POST'});
    if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        const box = document.getElementById('prop-msg');
        if (box) { box.textContent = (j && j.error) || t('prop_error'); box.style.display = ''; }
    }
    if (r.ok) { const box = document.getElementById('prop-msg'); if (box) box.style.display = 'none'; }
    _propLoad();
}
