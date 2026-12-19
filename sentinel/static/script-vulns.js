// Window "Vulnerabilities": what is installed on each machine (inventory sent by agents) matched against offline
// advisory data (OSV, CISA KEV, EPSS) in Sentinel (vulndb.py). Administrators only. Everything that comes from the
// data or an agent is shown as text. Two views: by machine and by CVE; every CVE id opens its page (script-cve.js).
// The view of one machine is shared with the Security Center (_vx* in script-cve.js).

let _vulnHost = null;
let _vulnView = 'hosts';                                   // hosts | cves
let _vulnTimer = null;
let _vulnData = null, _vulnCves = null;
let _vulnFindings = [];
const _vulnS = {hq: '', hkey: 'risk', hdir: -1,            // list of machines
                cq: '', ckey: 'rank', cdir: 1, cfix: 'all', ckev: false, csev: '', climit: 300};   // by CVE
const _vulnDetail = _vxNew('fix');                         // one machine
const _VU_SEV = {critical: 4, high: 3, medium: 2, low: 1, unknown: 0};

function _vuE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }
function _vuJs(s) { return _vuE(JSON.stringify(String(s == null ? '' : s))); }
function _vuTh(label, key, cur, dir, fn) { return '<th class="sc-th" onclick="' + fn + '(\'' + key + '\')">' + _vuE(label) + (cur === key ? (dir > 0 ? ' &#9650;' : ' &#9660;') : '') + '</th>'; }
function _vuCmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
function _vuKeepFocus(fn) {
    const el = document.activeElement, id = el && el.id, pos = el && el.selectionStart;
    fn();
    if (id) { const n = document.getElementById(id); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch (e) {} } }
}

function openVulns() {
    document.getElementById('vulns-modal').style.display = 'flex';
    _vulnHost = null;
    _vulnLoad();
    if (_vulnTimer) clearInterval(_vulnTimer);
    _vulnTimer = setInterval(() => {
        const a = document.activeElement;
        if (!_vulnHost && !(a && a.classList && a.classList.contains('sc-q'))) _vulnLoad();
    }, 15000);
}
function closeVulns() {
    document.getElementById('vulns-modal').style.display = 'none';
    if (_vulnTimer) { clearInterval(_vulnTimer); _vulnTimer = null; }
}

async function _vulnLoad() {
    const box = document.getElementById('vuln-body');
    const msg = document.getElementById('vuln-status');
    if (!box) return;
    try {
        const r = await fetch('/api/vulns/overview');
        if (!r.ok) { box.textContent = t('vuln_forbidden'); return; }
        _vulnData = await r.json();
        if (_vulnView === 'cves') {
            const c = await fetch('/api/vulns/cves');
            if (c.ok) _vulnCves = (await c.json()).cves || [];
        }
    } catch (e) { box.textContent = t('vuln_error'); return; }
    const m = _vulnData.data || {}, st = _vulnData.refresh || {};
    let line = m.updated ? t('vuln_data').replace('{n}', m.advisories || 0).replace('{k}', m.kev || 0).replace('{t}', m.updated) : t('vuln_nodata');
    if (st.running) line += ' · ' + t('vuln_refreshing') + ' ' + _vuE(st.progress || '');
    if (st.error) line += ' · ' + t('vuln_refresh_failed') + ': ' + _vuE(st.error);
    msg.innerHTML = line;
    if (!_vulnHost) _vulnRender();
}
function _vulnRender() { _vuKeepFocus(() => { const box = document.getElementById('vuln-body'); if (box && _vulnData && !_vulnHost) box.innerHTML = _vulnTabs() + (_vulnView === 'cves' ? _vulnCvesHtml() : _vulnHostsHtml()); }); }
function _vulnTabs() {
    const b = (v, k) => '<button class="btn btn-sm sc-tab' + (_vulnView === v ? ' active' : '') + '" onclick="_vulnSetView(\'' + v + '\')">' + _vuE(t(k)) + '</button>';
    return '<div class="sc-tabs vu-tabs">' + b('hosts', 'vuln_tab_hosts') + b('cves', 'vuln_tab_cves') +
        ' <a class="btn btn-sm" href="/api/sbom/cyclonedx" download title="' + _vuE(t('vuln_sbom_hint')) + '">SBOM</a></div>';
}
async function _vulnSetView(v) { _vulnView = v; _vulnHost = null; await _vulnLoad(); }
// A tile in the overview jumps to the list by CVE with that filter on.
async function _vulnJump(f) { Object.assign(_vulnS, {cq: '', cfix: 'all', ckev: false, csev: ''}, f); await _vulnSetView('cves'); }

// ── by machine ──────────────────────────────────────────────────────────
function _vulnHostKey(h, k) {
    const s = h.severity || {};
    switch (k) {
        case 'host': return h.host.toLowerCase();
        case 'os': return ((h.os_id || '') + ' ' + (h.os_version || '')).toLowerCase();
        case 'pkgs': return h.packages || 0;
        case 'kev': return h.kev || 0;
        case 'fixable': return h.fixable || 0;
        default: return (h.kev || 0) * 1e6 + (s.critical || 0) * 1e3 + (s.high || 0);          // risk
    }
}
function _vulnHostSort(k) { _vulnS.hdir = _vulnS.hkey === k ? -_vulnS.hdir : (k === 'host' || k === 'os' ? 1 : -1); _vulnS.hkey = k; _vulnRender(); }
function _vulnStack(h) {
    const s = h.severity || {}, tot = h.total || 0;
    if (!tot) return '<span class="vuln-ok">0</span>';
    return '<span class="vu-stack" title="' + _vuE(['critical', 'high', 'medium', 'low', 'unknown'].filter(k => s[k]).map(k => t('vuln_sev_' + k) + ': ' + s[k]).join(', ')) + '">' +
        ['critical', 'high', 'medium', 'low', 'unknown'].filter(k => s[k]).map(k => '<i class="vuln-' + k + '" style="flex:' + s[k] + '"></i>').join('') + '</span> <b>' + tot + '</b>' +
        (s.critical ? ' <span class="vu-sub">(' + s.critical + ' ' + _vuE(t('vuln_sev_critical').toLowerCase()) + ')</span>' : '');
}
function _vulnHostsHtml() {
    const q = _vulnS.hq.toLowerCase().split(/\s+/).filter(Boolean);
    const all = _vulnData.hosts || [];
    const rows = all.filter(h => !q.length || q.every(w => (h.host + ' ' + (h.os_name || '') + ' ' + (h.os_id || '')).toLowerCase().includes(w)))
        .sort((a, b) => (a.no_inventory ? 1 : 0) - (b.no_inventory ? 1 : 0) || _vuCmp(_vulnHostKey(a, _vulnS.hkey), _vulnHostKey(b, _vulnS.hkey)) * _vulnS.hdir || _vuCmp(a.host, b.host));
    if (!all.length) return '<div class="prop-empty">' + _vuE(t('vuln_none')) + '</div>';
    const tot = {critical: 0, high: 0, medium: 0, low: 0, unknown: 0, kev: 0, fixable: 0, all: 0};
    all.forEach(h => { if (!h.no_inventory) { Object.keys(h.severity || {}).forEach(s => tot[s] += h.severity[s]); tot.kev += h.kev || 0; tot.fixable += h.fixable || 0; tot.all += h.total || 0; } });
    const tile = (cls, num, label, jump) => '<div class="cve-tile vu-tile" onclick="_vulnJump(' + _vuE(JSON.stringify(jump)) + ')" title="' + _vuE(t('vx_tile_hint')) + '"><span class="' + cls + '">' + num + '</span><div class="prop-when">' + _vuE(label) + '</div></div>';
    const tiles = '<div class="cve-tiles">' + ['critical', 'high', 'medium', 'low'].map(s => tile('vu-num vu-n-' + s, tot[s], t('vuln_sev_' + s), {csev: s})).join('') +
        tile('vu-num vu-n-kev', tot.kev, 'KEV', {ckev: true}) + tile('vu-num vu-n-fix', tot.fixable, t('vx_fixable'), {cfix: 'fix'}) + tile('vu-num vu-n-nofix', Math.max(0, tot.all - tot.fixable), t('vx_notyet'), {cfix: 'nofix'}) + '</div>';
    const th = (l, k) => _vuTh(l, k, _vulnS.hkey, _vulnS.hdir, '_vulnHostSort');
    return tiles + '<div class="sc-tools"><input id="vu-hq" class="sc-q" type="search" placeholder="' + _vuE(t('vuln_search_host')) + '" value="' + _vuE(_vulnS.hq) + '" oninput="_vulnS.hq=this.value;_vulnRender()"></div>' +
        '<table class="vuln-tbl vuln-sticky vu-tbl"><thead><tr>' + th(t('vuln_host'), 'host') + th(t('vuln_os'), 'os') + th(t('vuln_pkgs'), 'pkgs') + th(t('vuln_findings'), 'risk') + th('KEV', 'kev') + th(t('vx_fixable'), 'fixable') + '</tr></thead><tbody>' +
        rows.map(h => h.no_inventory ? '<tr class="vuln-noinv"><td>' + _vuE(h.host) + '</td><td>' + _vuE(h.os_name || h.os_id || '') + '</td><td colspan="4"><span class="vu-sub">' + _vuE(t('vuln_no_inventory')) + '</span></td></tr>' :
            '<tr class="vuln-row" onclick="_vulnOpen(' + _vuJs(h.host) + ')"><td><b>' + _vuE(h.host) + '</b></td><td>' + _vuE((h.os_id || '') + ' ' + (h.os_version || '')) +
            (h.supported ? '' : ' <span class="vuln-unsup" title="' + _vuE(t('vuln_unsupported')) + '">?</span>') + '</td><td>' + (h.packages || 0) + '</td><td>' + _vulnStack(h) +
            '</td><td>' + (h.kev ? '<span class="vuln-kev">' + h.kev + '</span>' : '') + '</td><td>' + (h.fixable || 0) + (h.total && h.total > h.fixable ? ' <span class="vu-sub">/ ' + h.total + '</span>' : '') + '</td></tr>').join('') + '</tbody></table>' +
        '<div class="prop-when">' + _vuE(t('sc_shown').replace('{a}', rows.length).replace('{b}', all.length)) + '</div>';
}

// ── by CVE ──────────────────────────────────────────────────────────────
function _vulnCveFilter(skipFix) {
    const q = _vulnS.cq.toLowerCase().split(/\s+/).filter(Boolean);
    return (_vulnCves || []).filter(x => (skipFix || _vulnS.cfix === 'all' || (_vulnS.cfix === 'fix') === x.fixable) && (!_vulnS.ckev || x.kev) && (!_vulnS.csev || x.severity === _vulnS.csev) &&
        (!q.length || q.every(w => (x.cve + ' ' + x.summary).toLowerCase().includes(w))));
}
function _vulnCveRows() {
    let rows = _vulnCveFilter(false);
    const val = x => ({cve: x.cve, severity: _VU_SEV[x.severity], hosts: x.hosts, epss: x.epss || 0, packages: x.packages}[_vulnS.ckey]);
    if (_vulnS.ckey !== 'rank') rows = rows.slice().sort((a, b) => _vuCmp(val(a), val(b)) * _vulnS.cdir);
    return rows;
}
function _vulnCveSort(k) { _vulnS.cdir = _vulnS.ckey === k ? -_vulnS.cdir : (k === 'cve' ? 1 : -1); _vulnS.ckey = k; _vulnRender(); }
function _vulnCset(k, v) { _vulnS[k] = v; _vulnS.climit = 300; _vulnRender(); }
function _vulnCvesHtml() {
    if (_vulnCves == null) return '<div class="prop-empty">' + _vuE(t('cve_loading')) + '</div>';
    const base = _vulnCveFilter(true), nFix = base.filter(x => x.fixable).length;
    const rows = _vulnCveRows(), shown = rows.slice(0, _vulnS.climit);
    const cnt = {}; _vulnCves.filter(x => (_vulnS.cfix === 'all' || (_vulnS.cfix === 'fix') === x.fixable) && (!_vulnS.ckev || x.kev)).forEach(x => cnt[x.severity] = (cnt[x.severity] || 0) + 1);
    const sevBtn = k => cnt[k] ? '<button class="vu-chipbtn' + (_vulnS.csev === k ? ' active' : '') + '" onclick="_vulnCset(\'csev\',' + (_vulnS.csev === k ? '\'\'' : '\'' + k + '\'') + ')"><span class="vuln-chip vuln-' + k + '">&nbsp;</span> ' + _vuE(t('vuln_sev_' + k)) + ' <b>' + cnt[k] + '</b></button>' : '';
    const seg = '<span class="vu-seg">' + [['fix', t('vx_fixable'), nFix], ['nofix', t('vx_notyet'), base.length - nFix], ['all', t('vuln_f_all'), base.length]].map(o => '<button class="' + (_vulnS.cfix === o[0] ? 'active' : '') + '" onclick="_vulnCset(\'cfix\',\'' + o[0] + '\')">' + _vuE(o[1]) + ' <b>' + o[2] + '</b></button>').join('') + '</span>';
    const th = (l, k) => _vuTh(l, k, _vulnS.ckey, _vulnS.cdir, '_vulnCveSort');
    return '<div class="vu-bar">' + seg + ['critical', 'high', 'medium', 'low', 'unknown'].map(sevBtn).join('') + '<button class="vu-chipbtn' + (_vulnS.ckev ? ' active' : '') + '" onclick="_vulnCset(\'ckev\',' + !_vulnS.ckev + ')"><span class="vuln-kev">KEV</span></button></div>' +
        '<div class="sc-tools"><input id="vu-cq" class="sc-q" type="search" placeholder="' + _vuE(t('vuln_search_cve')) + '" value="' + _vuE(_vulnS.cq) + '" oninput="_vulnS.cq=this.value;_vulnS.climit=300;_vulnRender()"><button class="btn btn-sm" onclick="_vulnCveCsv()">CSV</button></div>' +
        (_vulnS.cfix === 'nofix' ? '<div class="vu-hint">' + _vuE(t('vx_notyet_hint')) + '</div>' : '') +
        (shown.length ? '<table class="vuln-tbl vuln-sticky vu-tbl"><thead><tr>' + th(t('vuln_severity'), 'severity') + th('CVE', 'cve') + th(t('vuln_machines'), 'hosts') + '<th>' + _vuE(t('vx_update')) + '</th>' + th('EPSS', 'epss') + '</tr></thead><tbody>' +
            shown.map(x => '<tr><td><span class="vuln-chip vuln-' + _vuE(x.severity) + ' vu-pill">' + _vuE(t('vuln_sev_' + x.severity)) + '</span></td><td>' + _cveLink(x.cve) + (x.kev ? ' <span class="vuln-kev" title="' + _vuE(t('vuln_kev_hint')) + '">KEV</span>' : '') + (x.ransomware ? ' &#9760;' : '') +
                (x.summary ? '<div class="vu-sub">' + _vuE(x.summary) + '</div>' : '') + '</td><td>' + x.hosts + '<div class="vu-sub">' + x.packages + ' ' + _vuE(t('vuln_pkgs_col').toLowerCase()) + '</div></td><td>' + (x.fixable ? '<span class="vu-to">' + _vuE(t('vx_fixable')) + '</span>' : '<span class="vu-nofix">' + _vuE(t('vx_notyet')) + '</span>') +
                '</td><td class="vu-nowrap">' + _vxEpss(x.epss) + '</td></tr>').join('') + '</tbody></table>' : '<div class="prop-empty">' + _vuE(t('vx_none_filter')) + '</div>') +
        '<div class="prop-when">' + _vuE(t('sc_shown').replace('{a}', shown.length).replace('{b}', rows.length)) + '</div>' +
        (rows.length > shown.length ? '<button class="btn btn-sm" onclick="_vulnS.climit+=500;_vulnRender()">' + _vuE(t('vuln_more')) + '</button>' : '');
}
function _vulnCveCsv() {
    const q = c => '"' + String(c == null ? '' : c).replace(/"/g, '""') + '"';
    const text = [['cve', 'severity', 'machines', 'packages', 'fixable', 'kev', 'epss', 'summary']].concat(_vulnCveRows().map(x => [x.cve, x.severity, x.hosts, x.packages, x.fixable, x.kev, x.epss, x.summary])).map(r => r.map(q).join(',')).join('\r\n');
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], {type: 'text/csv;charset=utf-8'})); a.download = 'vulnerabilities-by-cve.csv'; document.body.appendChild(a); a.click(); a.remove();
}

async function _vulnRefresh() {
    const r = await fetch('/api/vulns/refresh', {method: 'POST'});
    const msg = document.getElementById('vuln-status');
    if (r.status === 403) { msg.textContent = t('vuln_forbidden'); return; }
    _vulnLoad();
}
function _vulnBack() { _vulnHost = null; _vulnLoad(); }

// ── one machine (shared view) ───────────────────────────────────────────
async function _vulnOpen(host) {
    _vulnHost = host;
    const box = document.getElementById('vuln-body');
    try {
        const r = await fetch('/api/vulns/host/' + encodeURIComponent(host));
        if (!r.ok) { box.textContent = t('vuln_forbidden'); return; }
        _vulnFindings = (await r.json()).findings || [];
    } catch (e) { box.textContent = t('vuln_error'); return; }
    Object.assign(_vulnDetail, _vxNew(_vulnFindings.some(x => x.fixed) ? 'fix' : 'all'));
    _vxRegister('vu', _vulnDetail, () => _vulnFindings, _vulnDetailDraw, () => _vxCsv(_vulnHost, _vxSorted(_vxFilter(_vulnFindings, _vulnDetail), _vulnDetail)),
        () => ' <button class="btn btn-sm" onclick="openSecCenterHost(' + _vuJs(_vulnHost) + ')">' + _vuE(t('vuln_open_sc')) + '</button>' +
            ' <a class="btn btn-sm" href="/api/sbom/cyclonedx?host=' + encodeURIComponent(_vulnHost) + '" download title="' + _vuE(t('vuln_sbom_hint')) + '">SBOM</a>');
    _vulnDetailDraw();
}
function _vulnDetailDraw() {
    const inner = document.getElementById('vu-detail');
    if (inner) { _vxDraw('vu', inner); return; }                      // only the table part: the search field keeps the cursor
    const box = document.getElementById('vuln-body');
    const head = '<div class="vuln-bar"><button class="btn btn-sm" onclick="_vulnBack()">&larr; ' + _vuE(t('vuln_back')) + '</button> <b class="vu-host">' + _vuE(_vulnHost) + '</b> <span class="vu-sub">' + _vulnFindings.length + ' ' + _vuE(t('vuln_findings').toLowerCase()) + '</span></div>';
    box.innerHTML = head + '<div id="vu-detail"></div>';
    _vxDraw('vu', document.getElementById('vu-detail'));
}
