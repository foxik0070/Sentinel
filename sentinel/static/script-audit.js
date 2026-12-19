// Window "Audit": who did what in Sentinel, in a log that proves it was not altered (hash chain, audit.py). Superadmin only.
// Everything from the log is shown as text (escaped).

let _auQ = '', _auKind = '', _auOffset = 0;
const _AU_PAGE = 100;

function _auE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }

function openAudit() { document.getElementById('audit-modal').style.display = 'flex'; _auOffset = 0; _auLoad(); }
function closeAudit() { document.getElementById('audit-modal').style.display = 'none'; }
function _auParams() { return 'kind=' + encodeURIComponent(_auKind) + '&q=' + encodeURIComponent(_auQ); }
function _auSet(k, v) { if (k === 'q') _auQ = v; else _auKind = v; _auOffset = 0; _auLoad(); }
function _auPage(d) { _auOffset = Math.max(0, _auOffset + d * _AU_PAGE); _auLoad(); }

async function _auLoad() {
    const box = document.getElementById('au-body');
    if (!box) return;
    let d;
    try {
        const r = await fetch('/api/audit?limit=' + _AU_PAGE + '&offset=' + _auOffset + '&' + _auParams());
        if (!r.ok) { box.textContent = t('au_forbidden'); return; }
        d = await r.json();
    } catch (e) { box.textContent = t('au_error'); return; }
    const kinds = d.kinds || [];
    const bar = '<div class="sc-tools"><input class="sc-q" type="search" placeholder="' + _auE(t('au_search')) + '" value="' + _auE(_auQ) + '" onchange="_auSet(\'q\', this.value)">' +
        '<select onchange="_auSet(\'kind\', this.value)"><option value="">' + _auE(t('au_all_kinds')) + '</option>' + kinds.map(k => '<option value="' + k + '"' + (_auKind === k ? ' selected' : '') + '>' + _auE(t('au_kind_' + k)) + '</option>').join('') + '</select>' +
        '<button class="btn btn-sm" onclick="_auVerify()">' + _auE(t('au_verify')) + '</button> <a class="btn btn-sm" href="/api/audit/export.csv?' + _auParams() + '">CSV</a></div><div id="au-verify" class="prop-result" style="display:none"></div>';
    const rows = d.rows.map(r => '<tr><td>' + _auE((r.ts || '').slice(0, 19).replace('T', ' ')) + '</td><td>' + _auE(r.actor) + (r.role ? ' <span class="prop-when">' + _auE(r.role) + '</span>' : '') + '</td><td>' + _auE(r.ip) + '</td><td><span class="sc-fl">' + _auE(t('au_kind_' + r.kind)) + '</span></td><td>' +
        _auE(r.action) + '</td><td>' + _auE(r.target) + '</td><td>' + _auE(r.detail) + '</td></tr>').join('');
    const from = d.total ? _auOffset + 1 : 0, to = Math.min(d.total, _auOffset + _AU_PAGE);
    box.innerHTML = bar + '<table class="vuln-tbl"><thead><tr><th>' + _auE(t('au_when')) + '</th><th>' + _auE(t('au_who')) + '</th><th>IP</th><th>' + _auE(t('au_kind')) + '</th><th>' + _auE(t('au_action')) + '</th><th>' + _auE(t('au_target')) + '</th><th>' + _auE(t('au_detail')) + '</th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="7">' + _auE(t('au_none')) + '</td></tr>') + '</tbody></table><div class="sc-tools"><button class="btn btn-sm" ' + (_auOffset ? '' : 'disabled ') + 'onclick="_auPage(-1)">&larr;</button> ' + from + '&ndash;' + to + ' / ' + d.total + ' <button class="btn btn-sm" ' + (to < d.total ? '' : 'disabled ') + 'onclick="_auPage(1)">&rarr;</button></div>';
}
async function _auVerify() {
    const m = document.getElementById('au-verify');
    m.style.display = ''; m.textContent = t('au_verifying');
    try {
        const r = await fetch('/api/audit/verify'); const j = await r.json();
        m.style.color = j.ok ? '#2ea043' : '#f85149';
        m.textContent = j.ok ? t('au_ok').replace('{n}', j.n) : t('au_broken').replace('{id}', j.bad_id == null ? '?' : j.bad_id) + ' ' + (j.reason || '');
    } catch (e) { m.textContent = t('au_error'); }
}
