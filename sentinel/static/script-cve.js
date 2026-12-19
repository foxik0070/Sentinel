// Page of one vulnerability (CVE or advisory id): what it is, how dangerous, where it is fixed and which of our machines
// it affects. Opened from every list that shows a CVE id (openCve). Administrators only. All data is shown as text.

const _CVE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$/, _CVE_STRICT = /^CVE-\d{4}-\d{4,9}$/;
function _cvE(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch])); }

// A CVE id in a table: a link to its page. Anything that is not a plain id stays text.
function _cveLink(id) {
    if (!_CVE_ID.test(String(id || ''))) return _cvE(id);
    return '<a class="cve-link" href="#cve" onclick="openCve(' + _cvE(JSON.stringify(String(id))) + ');return false;">' + _cvE(id) + '</a>';
}

function closeCve() { const m = document.getElementById('cve-modal'); if (m) m.style.display = 'none'; }

async function openCve(id) {
    if (!_CVE_ID.test(String(id || ''))) return;
    let m = document.getElementById('cve-modal');
    if (!m) {
        m = document.createElement('div'); m.id = 'cve-modal'; m.className = 'modal-overlay'; m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = ev => { if (ev.target === m) closeCve(); };
        document.body.appendChild(m);
    }
    m.style.display = 'flex'; m.style.zIndex = 1600;
    // Official record and NVD one click away, right in the header (only for real CVE ids: the id is validated before it goes into a URL)
    const official = _CVE_STRICT.test(id) ? ' <a class="btn btn-sm" target="_blank" rel="noopener noreferrer" href="https://www.cve.org/CVERecord?id=' + _cvE(id) + '">cve.org &#8599;</a> ' +
        '<a class="btn btn-sm" target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/vuln/detail/' + _cvE(id) + '">NVD &#8599;</a>' : '';
    const shell = body => '<div class="modal" style="width:980px;max-width:97%;display:flex;flex-direction:column;max-height:90vh;"><div class="modal-header"><span><i class="fa-solid fa-bug" style="color:var(--accent);"></i> ' +
        _cvE(id) + official + '</span><i title="Zavřít" class="fa-solid fa-times" style="cursor:pointer" onclick="closeCve()"></i></div><div class="modal-body" style="overflow:auto;">' + body + '</div></div>';
    m.innerHTML = shell(_cvE(t('cve_loading')));
    let d;
    try {
        const r = await fetch('/api/vulns/cve/' + encodeURIComponent(id));
        d = await r.json();
        if (r.status === 404) { m.innerHTML = shell('<div class="prop-empty">' + _cvE(t('cve_unknown')) + '</div>' + _cveExternal(id, d)); return; }
        if (!r.ok) { m.innerHTML = shell(_cvE(t('vuln_forbidden'))); return; }
    } catch (e) { m.innerHTML = shell(_cvE(t('vuln_error'))); return; }
    m.innerHTML = shell(_cveBody(d));
}

function _cveExternal(id, d) {
    const links = [];
    if (_CVE_STRICT.test(id)) {
        links.push(['NVD', 'https://nvd.nist.gov/vuln/detail/' + id], ['cve.org', 'https://www.cve.org/CVERecord?id=' + id]);
        if (d && d.kev) links.push(['CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + id]);
    }
    ((d && d.text && d.text.refs) || []).slice(0, 12).forEach(r => { try { links.push([new URL(r.url).hostname + (r.type ? ' (' + r.type.toLowerCase() + ')' : ''), r.url]); } catch (e) {} });
    if (!links.length) return '';
    return '<h4>' + _cvE(t('cve_links')) + '</h4><div class="cve-links">' + links.map(l => '<a class="btn btn-sm" target="_blank" rel="noopener noreferrer" href="' + _cvE(l[1]) + '">' + _cvE(l[0]) + ' &#8599;</a>').join(' ') + '</div>';
}

function _cveBody(d) {
    const sev = d.severity || 'unknown';
    const tiles = '<div class="cve-tiles"><div class="cve-tile"><span class="vuln-chip vuln-' + _cvE(sev) + '">&nbsp;</span> <b>' + _cvE(t('vuln_sev_' + sev)) + '</b><div class="prop-when">' + _cvE(t('vuln_severity')) + '</div></div>' +
        '<div class="cve-tile">' + (d.epss ? '<b>' + (d.epss.score * 100).toFixed(1) + ' %</b><div class="prop-when">' + _cvE(t('cve_epss_hint').replace('{p}', (d.epss.pct * 100).toFixed(0))) + '</div>' : '<b>&ndash;</b><div class="prop-when">EPSS</div>') + '</div>' +
        '<div class="cve-tile">' + (d.kev ? '<span class="vuln-kev">KEV</span> <b>' + _cvE(d.kev.added || '') + '</b>' + (d.kev.ransomware ? ' &#9760; ' + _cvE(t('cve_ransom')) : '') + '<div class="prop-when">' + _cvE(d.kev.name || t('vuln_kev_hint')) + '</div>' :
            '<b>&ndash;</b><div class="prop-when">' + _cvE(t('cve_not_kev')) + '</div>') + '</div></div>';
    const tx = d.text;
    const desc = '<h4>' + _cvE(t('cve_description')) + '</h4>' + (tx ? '<div class="cve-desc">' + _cvE(tx.details) + '</div><div class="prop-when">' + _cvE(t('cve_source').replace('{s}', tx.source).replace('{d}', tx.fetched || '')) + '</div>' :
        (d.summary ? '<div class="cve-desc">' + _cvE(d.summary) + '</div>' : '') + '<div class="prop-when">' + _cvE(t('cve_no_text')) + '</div>');
    const hosts = d.hosts.length ? '<h4>' + _cvE(t('cve_affected')) + ' (' + d.hosts.length + ')</h4><table class="vuln-tbl"><thead><tr><th>' + _cvE(t('vuln_host')) + '</th><th>' + _cvE(t('vuln_package')) + '</th><th>' + _cvE(t('vuln_installed')) + '</th><th>' + _cvE(t('vuln_fixed_in')) + '</th></tr></thead><tbody>' +
        d.hosts.map(h => '<tr><td><a class="sc-host" onclick="openSecCenterHost(' + _cvE(JSON.stringify(h.host)) + ')">' + _cvE(h.host) + '</a></td><td>' + _cvE(h.package) + '</td><td>' + _cvE(h.installed) + '</td><td>' + (h.fixed ? _cvE(h.fixed) : '<span class="vuln-nofix">' + _cvE(t('vuln_nofix')) + '</span>') + '</td></tr>').join('') + '</tbody></table>' :
        '<h4>' + _cvE(t('cve_affected')) + '</h4><div class="prop-empty">' + _cvE(t('cve_affected_none')) + '</div>';
    const pk = d.packages.length ? '<h4>' + _cvE(t('cve_fixed_versions')) + '</h4><table class="vuln-tbl"><thead><tr><th>' + _cvE(t('cve_dist')) + '</th><th>' + _cvE(t('vuln_package')) + '</th><th>' + _cvE(t('cve_introduced')) + '</th><th>' + _cvE(t('vuln_fixed_in')) + '</th><th>' + _cvE(t('cve_advisory')) + '</th></tr></thead><tbody>' +
        d.packages.map(p => '<tr><td>' + _cvE(p.eco) + '</td><td>' + _cvE(p.pkg) + '</td><td>' + _cvE(p.introduced) + '</td><td>' + (p.fixed ? _cvE(p.fixed) : '<span class="vuln-nofix">' + _cvE(t('vuln_nofix')) + '</span>') + '</td><td>' + _cvE(p.advisory) + '</td></tr>').join('') + '</tbody></table>' : '';
    const adv = d.advisories.length ? '<h4>' + _cvE(t('cve_advisories')) + '</h4><table class="vuln-tbl"><tbody>' + d.advisories.map(a => '<tr><td>' + (a.id !== d.id && _CVE_ID.test(a.id) ? _cveLink(a.id) : _cvE(a.id)) + '</td><td>' + _cvE(a.severity || '') + '</td><td>' + _cvE(a.published || '') + '</td><td>' + _cvE(a.summary || '') + '</td></tr>').join('') + '</tbody></table>' : '';
    const aliases = tx && tx.aliases && tx.aliases.length ? '<div class="prop-when">' + _cvE(t('cve_aliases')) + ': ' + tx.aliases.map(a => _CVE_STRICT.test(a) && a !== d.id ? _cveLink(a) : _cvE(a)).join(', ') + '</div>' : '';
    return tiles + desc + aliases + hosts + pk + adv + _cveExternal(d.id, d);
}

// ───────────────────────────────────────────────────────────────────────────────────────────────────────────
// Shared view of the findings of ONE machine (used by the Vulnerabilities window and the Security Center window), so both
// look and behave the same: a filter bar (fixable / not fixable yet / all, severity with counts, KEV, search), a table with
// one finding per row (severity, CVE with its description, package and what to update to, exploitation probability) and an
// optional grouping by package (one update often closes many CVEs).
const _vxReg = {};
const _VX_SEV = ['critical', 'high', 'medium', 'low', 'unknown'];
const _VX_RANK = {critical: 4, high: 3, medium: 2, low: 1, unknown: 0};

function _vxPill(sev) { return '<span class="vuln-chip vuln-' + _cvE(sev) + ' vu-pill">' + _cvE(t('vuln_sev_' + sev)) + '</span>'; }
function _vxEpss(e) {
    if (e == null) return '<span class="vu-sub">&ndash;</span>';
    const p = Math.min(100, e * 100);
    return '<span class="vu-epss" title="EPSS"><i style="width:' + Math.max(2, Math.round(p)) + '%"></i></span> <span class="vu-sub">' + p.toFixed(p < 10 ? 1 : 0) + ' %</span>';
}
function _vxFix(x) {
    return x.fixed ? '<span class="vu-from">' + _cvE(x.installed) + '</span> <span class="vu-arrow">&rarr;</span> <b class="vu-to">' + _cvE(x.fixed) + '</b>'
                   : '<span class="vu-from">' + _cvE(x.installed) + '</span> <span class="vu-nofix">' + _cvE(t('vuln_nofix')) + '</span>';
}
function _vxSeg(id, key, options, cur) {
    return '<span class="vu-seg">' + options.map(o => '<button class="' + (cur === o.v ? 'active' : '') + '" onclick="_vxSet(\'' + id + '\',\'' + key + '\',' + _cvE(JSON.stringify(o.v)) + ')">' + _cvE(o.label) + (o.n != null ? ' <b>' + o.n + '</b>' : '') + '</button>').join('') + '</span>';
}
function _vxNew(fix) { return {q: '', sev: '', fix: fix || 'fix', kev: false, group: false, limit: 300, key: 'rank', dir: 1, open: new Set()}; }
function _vxRegister(id, state, getFindings, redraw, csv, extraBar) { _vxReg[id] = {s: state, get: getFindings, redraw, csv, extra: extraBar}; }
function _vxSet(id, key, v) { const r = _vxReg[id]; r.s[key] = v; if (key !== 'limit') r.s.limit = 300; r.redraw(); }
function _vxSort(id, k) { const s = _vxReg[id].s; s.dir = s.key === k ? -s.dir : (k === 'cve' || k === 'package' ? 1 : -1); s.key = k; _vxReg[id].redraw(); }
function _vxToggle(id, k) { const s = _vxReg[id].s; if (s.open.has(k)) s.open.delete(k); else s.open.add(k); _vxReg[id].redraw(); }

function _vxFilter(all, s, skipFix) {
    const q = s.q.toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter(x => (skipFix || s.fix === 'all' || (s.fix === 'fix') === !!x.fixed) && (!s.kev || x.kev) && (!s.sev || x.severity === s.sev) &&
        (!q.length || q.every(w => (x.cve + ' ' + x.package + ' ' + x.installed + ' ' + (x.fixed || '') + ' ' + (x.summary || '')).toLowerCase().includes(w))));
}
function _vxSorted(rows, s) {
    if (s.key === 'rank') return rows;
    const val = x => ({cve: x.cve, severity: _VX_RANK[x.severity], package: x.package.toLowerCase(), epss: x.epss || 0}[s.key]);
    return rows.slice().sort((a, b) => { const p = val(a), q = val(b); return (p < q ? -1 : p > q ? 1 : 0) * s.dir; });
}
function _vxRow(x) {
    return '<tr><td>' + _vxPill(x.severity) + '</td><td>' + _cveLink(x.cve) + (x.kev ? ' <span class="vuln-kev" title="' + _cvE(t('vuln_kev_hint')) + '">KEV</span>' : '') + (x.ransomware ? ' &#9760;' : '') +
        (x.summary ? '<div class="vu-sub">' + _cvE(x.summary) + '</div>' : '') + '</td><td>' + _cvE(x.package) + '<div class="vu-sub">' + _vxFix(x) + '</div></td><td class="vu-nowrap">' + _vxEpss(x.epss) + '</td></tr>';
}
function _vxGroups(rows) {
    const g = {};
    rows.forEach(x => { const k = x.package + '|' + x.installed; (g[k] = g[k] || {key: k, package: x.package, installed: x.installed, items: []}).items.push(x); });
    return Object.values(g).map(o => {
        o.worst = o.items.reduce((m, x) => Math.max(m, _VX_RANK[x.severity]), 0);
        o.kev = o.items.filter(x => x.kev).length;
        o.fixes = [...new Set(o.items.map(x => x.fixed).filter(Boolean))];
        o.allFixed = o.items.every(x => x.fixed);
        return o;
    }).sort((a, b) => (b.kev > 0) - (a.kev > 0) || b.worst - a.worst || b.items.length - a.items.length || (a.package < b.package ? -1 : 1));
}
function _vxGroupRows(id, rows, s) {
    return _vxGroups(rows).map(g => {
        const open = s.open.has(g.key), names = Object.keys(_VX_RANK).find(k => _VX_RANK[k] === g.worst);
        const head = '<tr class="vuln-row vu-grp" onclick="_vxToggle(\'' + id + '\',' + _cvE(JSON.stringify(g.key)) + ')"><td>' + _vxPill(names) + '</td><td>' + (open ? '&#9662; ' : '&#9656; ') + '<b>' + g.items.length + '</b> CVE' +
            (g.kev ? ' <span class="vuln-kev">KEV ' + g.kev + '</span>' : '') + '</td><td>' + _cvE(g.package) + '<div class="vu-sub"><span class="vu-from">' + _cvE(g.installed) + '</span> ' +
            (g.allFixed ? '<span class="vu-arrow">&rarr;</span> <b class="vu-to">' + _cvE(g.fixes[0]) + '</b>' + (g.fixes.length > 1 ? ' <span class="vu-sub">+' + (g.fixes.length - 1) + '</span>' : '') : '<span class="vu-nofix">' + _cvE(t('vuln_nofix')) + '</span>') + '</div></td><td></td></tr>';
        return head + (open ? g.items.map(_vxRow).join('') : '');
    }).join('');
}
function _vxView(id) {
    const r = _vxReg[id], s = r.s, all = r.get();
    const base = _vxFilter(all, s, true);
    const nFix = base.filter(x => x.fixed).length, nNo = base.length - nFix;
    const rows = _vxSorted(_vxFilter(all, s), s);
    const cnt = {}; _vxFilter(all, Object.assign({}, s, {sev: ''})).forEach(x => cnt[x.severity] = (cnt[x.severity] || 0) + 1);
    const sevBtn = k => cnt[k] ? '<button class="vu-chipbtn' + (s.sev === k ? ' active' : '') + '" onclick="_vxSet(\'' + id + '\',\'sev\',' + (s.sev === k ? '\'\'' : '\'' + k + '\'') + ')"><span class="vuln-chip vuln-' + k + '">&nbsp;</span> ' + _cvE(t('vuln_sev_' + k)) + ' <b>' + cnt[k] + '</b></button>' : '';
    const bar = '<div class="vu-bar">' + _vxSeg(id, 'fix', [{v: 'fix', label: t('vx_fixable'), n: nFix}, {v: 'nofix', label: t('vx_notyet'), n: nNo}, {v: 'all', label: t('vuln_f_all'), n: base.length}], s.fix) +
        _VX_SEV.map(sevBtn).join('') + '<button class="vu-chipbtn' + (s.kev ? ' active' : '') + '" onclick="_vxSet(\'' + id + '\',\'kev\',' + !s.kev + ')"><span class="vuln-kev">KEV</span></button>' +
        '<label class="sc-chk"><input type="checkbox"' + (s.group ? ' checked' : '') + ' onchange="_vxSet(\'' + id + '\',\'group\',this.checked)"> ' + _cvE(t('vx_group')) + '</label></div>' +
        '<div class="sc-tools"><input id="vx-q-' + id + '" class="sc-q" type="search" placeholder="' + _cvE(t('sc_search_vuln')) + '" value="' + _cvE(s.q) + '" oninput="_vxReg[\'' + id + '\'].s.q=this.value;_vxReg[\'' + id + '\'].s.limit=300;_vxReg[\'' + id + '\'].redraw()">' +
        '<button class="btn btn-sm" onclick="_vxReg[\'' + id + '\'].csv()">CSV</button>' + (r.extra ? r.extra() : '') + '</div>' +
        (s.fix === 'nofix' ? '<div class="vu-hint">' + _cvE(t('vx_notyet_hint')) + '</div>' : '');
    const th = (l, k) => '<th class="sc-th" onclick="_vxSort(\'' + id + '\',\'' + k + '\')">' + _cvE(l) + (s.key === k ? (s.dir > 0 ? ' &#9650;' : ' &#9660;') : '') + '</th>';
    let body;
    if (!rows.length) body = '<div class="prop-empty">' + _cvE(t(all.length ? 'vx_none_filter' : 'vuln_none_host')) + '</div>';
    else {
        const shown = rows.slice(0, s.limit);
        body = '<table class="vuln-tbl vuln-sticky vu-tbl"><thead><tr>' + th(t('vuln_severity'), 'severity') + th('CVE', 'cve') + th(t('vuln_package') + ' / ' + t('vx_update'), 'package') + th('EPSS', 'epss') + '</tr></thead><tbody>' +
            (s.group ? _vxGroupRows(id, rows, s) : shown.map(_vxRow).join('')) + '</tbody></table>' +
            '<div class="prop-when">' + _cvE(t('vuln_shown').replace('{a}', s.group ? rows.length : shown.length).replace('{b}', rows.length).replace('{c}', all.length)) + '</div>' +
            (!s.group && rows.length > shown.length ? '<button class="btn btn-sm" onclick="_vxSet(\'' + id + '\',\'limit\',' + (s.limit + 500) + ')">' + _cvE(t('vuln_more')) + '</button>' : '');
    }
    return bar + body;
}
// Redraw into `box` without losing the cursor in the search field.
function _vxDraw(id, box) {
    const el = document.activeElement, fid = el && el.id, pos = el && el.selectionStart;
    box.innerHTML = _vxView(id);
    if (fid) { const n = document.getElementById(fid); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch (e) {} } }
}
function _vxCsv(host, rows) {
    const q = c => '"' + String(c == null ? '' : c).replace(/"/g, '""') + '"';
    const text = [['cve', 'severity', 'package', 'installed', 'fixed', 'kev', 'epss', 'advisory']].concat(rows.map(x => [x.cve, x.severity, x.package, x.installed, x.fixed, x.kev, x.epss, x.advisory])).map(r => r.map(q).join(',')).join('\r\n');
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], {type: 'text/csv;charset=utf-8'})); a.download = host + '-vulnerabilities.csv'; document.body.appendChild(a); a.click(); a.remove();
}
