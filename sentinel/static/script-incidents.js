// UI stage 4: unified incident list with filters and saved views (9),
// detail in a side panel (11) with a timeline (12) and "Undo" instead of
// confirmations (23). Cards are built by the server; here they are only filtered and completed.

function _incEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function _incLs(k, v) {
    try { if (v === undefined) return JSON.parse(localStorage.getItem(k) || 'null'); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; }
}

// ── Filters (9) ─────────────────────────────────────────────────────────────
const _INC_SEV = ['critical', 'high', 'medium', 'low'];
const _INC_CH = ['security', 'agent', 'infra', 'root'];
let _incFilter = { sev: [], ch: [] };

function _incActiveFilter() { return _incFilter.sev.length || _incFilter.ch.length; }

function _incToggle(kind, value) {
    const a = _incFilter[kind];
    const i = a.indexOf(value);
    if (i >= 0) a.splice(i, 1); else a.push(value);
    _incBar();
    _incApply();
}

function _incClearFilter() { _incFilter = { sev: [], ch: [] }; _incBar(); _incApply(); }

function _incViews() { return _incLs('sentinel_inc_views') || {}; }

function _incSaveView() {
    const name = prompt(t('inc_view_name'));
    if (!name) return;
    const p = _incViews();
    p[name.slice(0, 40)] = { kanal: currentOpenChannel, sev: [..._incFilter.sev], ch: [..._incFilter.ch] };
    _incLs('sentinel_inc_views', p);
    showToast(t('inc_view_saved', { name: name }), 'success');
    _incBar();
}

function _incOpenView(name) {
    const v = _incViews()[name];
    if (!v) return;
    _incFilter = { sev: [...(v.sev || [])], ch: [...(v.ch || [])] };
    if (v.kanal && v.kanal !== currentOpenChannel) openIssuesModal(v.kanal);
    else { _incBar(); _incApply(); }
}

function _incDeleteView(name) {
    const p = _incViews();
    delete p[name];
    _incLs('sentinel_inc_views', p);
    _incBar();
}

function _incBar() {
    const modal = document.getElementById('dedicated-issues-modal');
    const body = document.getElementById('dedicated-modal-body');
    if (!modal || !body) return;
    let bar = document.getElementById('inc-filter-bar');
    if (!bar) {
        bar = document.createElement('div');
        bar.id = 'inc-filter-bar';
        body.parentElement.insertBefore(bar, body);
    }
    // "Delete all in category" makes no sense in the list of all incidents.
    const deleteAll = modal.querySelector('[onclick="deleteAllInChannel()"]');
    if (deleteAll) deleteAll.style.display = currentOpenChannel === 'all' ? 'none' : '';
    if (currentOpenChannel === 'rt') { bar.style.display = 'none'; return; }
    bar.style.display = '';
    const chip = (kind, v, txt, extra) => `<button type="button" class="chip inc-chip ${_incFilter[kind].includes(v) ? 'on' : ''} ${extra || ''}"
        onclick="_incToggle('${kind}','${v}')" aria-pressed="${_incFilter[kind].includes(v)}">${txt}</button>`;
    const sev = _INC_SEV.map(s => chip('sev', s, `<i class="fa-solid ${(_SEV_ICONS || {})[s] || ''}"></i>${t('sev_' + s)}`, 'sev-' + s)).join('');
    const ch = currentOpenChannel === 'all'
        ? _INC_CH.filter(c => c !== 'root' || ['admin', 'superadmin'].includes(window.currentRole)).map(c => chip('ch', c, t('mynotify_cat_' + c))).join('') : '';
    const views = Object.keys(_incViews());
    const sel = views.length ? `<select class="field inc-views" onchange="if(this.value)_incOpenView(this.value);this.value=''" aria-label="${t('inc_views')}">
        <option value="">${t('inc_views')} (${views.length})</option>${views.map(n => `<option value="${_incEsc(n)}">${_incEsc(n)}</option>`).join('')}</select>` : '';
    bar.innerHTML = `<div class="inc-row">${sev}${ch ? '<span class="inc-sep"></span>' + ch : ''}</div>
        <div class="inc-row inc-row2">${sel}
        <button type="button" class="btn btn-sm" onclick="_incSaveView()"><i class="fa-solid fa-bookmark"></i> ${t('inc_save_view')}</button>
        ${_incActiveFilter() ? `<button type="button" class="btn btn-sm btn-ghost" onclick="_incClearFilter()"><i class="fa-solid fa-xmark"></i> ${t('inc_clear_filter')}</button>` : ''}
        <span class="inc-count muted" id="inc-count"></span></div>`;
}

// Filters cards after every re-render of the list; hides empty groups.
function _incApply() {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    const cards = [...body.querySelectorAll('[data-issue-card]')];
    let visible = 0;
    cards.forEach(k => {
        const hidden = _incHidden.has(k.getAttribute('data-issue-key'));
        const ok = !hidden
            && (!_incFilter.sev.length || _incFilter.sev.includes(k.dataset.sev))
            && (!_incFilter.ch.length || _incFilter.ch.includes(k.dataset.ch));
        k.style.display = ok ? '' : 'none';
        if (ok) visible++;
    });
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        if (!d.querySelector('[data-issue-card]')) return;
        const n = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none').length;
        d.style.display = n ? '' : 'none';
    });
    let empty = document.getElementById('inc-empty');
    if (cards.length && !visible && _incActiveFilter()) {
        if (!empty) {
            empty = document.createElement('div');
            empty.id = 'inc-empty';
            empty.className = 'inc-empty';
            body.appendChild(empty);
        }
        empty.innerHTML = `<i class="fa-solid fa-filter-circle-xmark"></i><p>${t('inc_no_match')}</p>
            <button type="button" class="btn" onclick="_incClearFilter()">${t('inc_clear_filter')}</button>`;
    } else if (empty) empty.remove();
    const c = document.getElementById('inc-count');
    if (c) c.textContent = cards.length ? t('inc_shown', { n: visible, total: cards.length }) : '';
    _incBatch(!!_incTextQ);
}

// ── Stage 6 (27): long list in batches ──────────────────────────────────────
// Hundreds of cards are rendered only up to _incLimit; the rest is hidden by a class (not
// style.display, which the filters control) and shown by a button. The limit survives
// the automatic refresh every 3 s, a new channel resets it to the start. During a text
// search there is no batching — a matching card must not stay beyond the limit.
const _INC_BATCH = 50;
let _incLimit = _INC_BATCH, _incTextQ = '';

function _incMore() { _incLimit += _INC_BATCH; _incBatch(false); }

function _incBatch(turnOff) {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    body.querySelectorAll('.inc-pozdeji').forEach(el => el.classList.remove('inc-pozdeji'));
    let tl = document.getElementById('inc-more');
    const visible = [...body.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
    const remaining = turnOff ? 0 : Math.max(0, visible.length - _incLimit);
    if (!remaining) { if (tl) tl.remove(); return; }
    visible.slice(_incLimit).forEach(k => k.classList.add('inc-pozdeji'));
    // a group whose cards are all beyond the limit is hidden too
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        const cards = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
        if (cards.length && cards.every(k => k.classList.contains('inc-pozdeji'))) d.classList.add('inc-pozdeji');
    });
    if (!tl) {
        tl = document.createElement('button');
        tl.id = 'inc-more';
        tl.type = 'button';
        tl.className = 'btn inc-more';
        tl.onclick = _incMore;
    }
    // Only when it is not last: moving the node is a childList change watched by
    // the MutationObserver over the list — otherwise it would be called endlessly.
    if (body.lastElementChild !== tl) body.appendChild(tl);
    tl.textContent = t('inc_show_more', { n: Math.min(_INC_BATCH, remaining), rest: remaining });
}

document.addEventListener('DOMContentLoaded', () => {
    const body = document.getElementById('dedicated-modal-body');
    if (body) new MutationObserver(() => { _incBar(); _incApply(); }).observe(body, { childList: true });
    const modal = document.getElementById('dedicated-issues-modal');
    // New channel = clean filter (saved views set it themselves).
    if (modal) new MutationObserver(() => {
        if (getComputedStyle(modal).display === 'none') { _incFilter = { sev: [], ch: [] }; _incLimit = _INC_BATCH; _incTextQ = ''; }
    }).observe(modal, { attributes: true, attributeFilter: ['style'] });
});
document.addEventListener('sentinel:lang', () => { _incBar(); _incApply(); });

// The unified list has its own title.
function _incTitle() {
    if (currentOpenChannel !== 'all') return;
    const el = document.getElementById('dedicated-modal-title');
    if (el) el.innerHTML = `<i class="fa-solid fa-list-check" style="color:var(--accent)"></i> ${t('inc_all_title')}`;
}
document.addEventListener('DOMContentLoaded', () => {
    const el = document.getElementById('dedicated-modal-title');
    if (el) new MutationObserver(() => { if (currentOpenChannel === 'all' && !el.textContent.includes(t('inc_all_title'))) _incTitle(); })
        .observe(el, { childList: true, characterData: true, subtree: true });
});

// Open the unified list directly with a filter (from the overview tiles).
function openIncidents(sev, ch) {
    openIssuesModal('all');
    _incFilter = { sev: sev ? [sev] : [], ch: ch ? [ch] : [] };
    _incTitle();
    setTimeout(() => { _incBar(); _incApply(); }, 0);
}

// ── Undo instead of confirmations (23) ──────────────────────────────────────
// The action shows in the UI immediately (the card disappears), it is sent to the server only after 8 s.
// Undo cancels it. When the page is closed, pending actions are sent (keepalive).
const _incHidden = new Set();
const _incPending = new Map();

function _incDeferredAction(kb64, url, msg, err) {
    if (_incPending.has(kb64)) return;
    _incHidden.add(kb64);
    _incApply();
    _openIssueDrawerClose(kb64);
    const send = async () => {
        _incPending.delete(kb64);
        try {
            const r = await fetch(url, { method: 'POST' });
            if (!r.ok) throw new Error('HTTP ' + r.status);
        } catch (e) {
            _incHidden.delete(kb64);
            _incApply();
            showToast(err + ' (' + e.message + ')', 'error');
            return;
        }
        if (typeof refreshModalIssuesContent === 'function') await refreshModalIssuesContent(false);
        _incHidden.delete(kb64);
    };
    const timer = setTimeout(send, 8000);
    _incPending.set(kb64, { timer, url });
    showToast({ body: msg, type: 'info', timeout: 8000, action: { label: t('inc_undo'), fn: () => {
        clearTimeout(timer);
        _incPending.delete(kb64);
        _incHidden.delete(kb64);
        _incApply();
    } } });
}

window.addEventListener('pagehide', () => {
    _incPending.forEach(v => { clearTimeout(v.timer); try { fetch(v.url, { method: 'POST', keepalive: true }); } catch (e) {} });
    _incPending.clear();
});

// ── Detail in a side panel (11) + timeline (12) ─────────────────────────────
const _INC_EVENTS = {
    opened: ['fa-circle-plus', 'inc_ev_opened'], repeated: ['fa-repeat', 'inc_ev_repeated'], ack: ['fa-check', 'inc_ev_ack'],
    resolved: ['fa-circle-check', 'inc_ev_resolved'], opened_before: ['fa-clock-rotate-left', 'inc_ev_opened_before'],
    comment: ['fa-comment', 'inc_ev_comment'], action_proposed: ['fa-lightbulb', 'inc_ev_action_proposed'],
    action_done: ['fa-terminal', 'inc_ev_action_done'], fix: ['fa-wrench', 'inc_ev_fix'], autonomy: ['fa-robot', 'inc_ev_autonomy'],
};
let _drawerKey = null;

// 501: recurring agent finding -> proposal for a permanent config change (role variable
// in Ansible), not a one-off command. Just a hint: nothing changes by itself.
function _incCfgHint(h) {
    if (!h || !h.yaml) return '';
    return `<div class="sec-title">${t('inc_cfg_hint_title')}</div>
        <div class="inc-cfg-hint">
            <p>${_incEsc(t('inc_cfg_hint_' + h.reason, { n: h.repeats }))}</p>
            <pre><code>${_incEsc(h.yaml)}</code></pre>
            <div class="inc-cfg-hint-foot">
                <small>${t('inc_cfg_hint_where')}</small>
                <button type="button" class="btn btn-sm" onclick="_incCfgCopy(this)"><i class="fa-regular fa-copy"></i> ${t('inc_cfg_copy')}</button>
            </div>
        </div>`;
}

function _incCfgCopy(btn) {
    const code = btn.closest('.inc-cfg-hint').querySelector('code').textContent;
    try { navigator.clipboard.writeText(code).then(() => _showToast(t('inc_cfg_copied'), 'success')); }
    catch (e) { _showToast(t('inc_cfg_copy_failed'), 'error'); }
}

function _openIssueDrawerClose(kb64) {
    if (kb64 && kb64 !== _drawerKey) return;
    const d = document.getElementById('issue-drawer');
    if (d) d.style.display = 'none';
    _drawerKey = null;
}

async function _openIssueDrawer(kb64) {
    let d = document.getElementById('issue-drawer');
    if (!d) {
        d = document.createElement('div');
        d.id = 'issue-drawer';
        d.className = 'modal-overlay inc-drawer-overlay';
        d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true');
        d.onclick = e => { if (e.target === d) _openIssueDrawerClose(); };
        document.body.appendChild(d);
    }
    _drawerKey = kb64;
    // Above the highest open window: the application raises window z-index at runtime,
    // a fixed value ended up below the incident window.
    const maxZ = Math.max(600, ...[...document.querySelectorAll('.modal-overlay')]
        .filter(x => x !== d && getComputedStyle(x).display !== 'none')
        .map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    d.style.zIndex = String(maxZ + 1);
    d.innerHTML = `<aside class="modal inc-drawer"><div class="modal-header"><span>${t('inc_detail')}</span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">${'<div class="skeleton-row"></div>'.repeat(4)}</div></aside>`;
    d.style.display = 'flex';
    let data;
    try {
        const r = await fetch(`/api/issues/${kb64}/detail?lang=${encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs')}`);
        if (!r.ok) throw new Error('HTTP ' + r.status);
        data = await r.json();
    } catch (e) {
        d.querySelector('.modal-body').innerHTML = `<div class="inc-empty"><i class="fa-solid fa-triangle-exclamation"></i><p>${t('load_error')} (${_incEsc(e.message)})</p></div>`;
        return;
    }
    if (_drawerKey !== kb64) return;
    const i = data.issue || {};
    const axis = (data.events || []).map(u => {
        const [ik, key] = _INC_EVENTS[u.typ] || ['fa-circle', u.typ];
        const who = u.by ? ` · <b>${_incEsc(u.by)}</b>` : '';
        const extraCount = u.typ === 'repeated' ? ` ×${u.n}` : '';
        const state = u.typ === 'autonomy' ? (u.ok ? ' ✓' : ' ✗') : (u.status ? ` · ${_incEsc(u.status)}` : '');
        return `<li class="inc-ev inc-ev-${u.typ}"><i class="fa-solid ${ik}"></i><div><div class="inc-ev-h">${t(key)}${extraCount}${who}${state}
            <span>${timeHtml(u.ts)}</span></div>${u.text ? `<div class="inc-ev-t">${_incEsc(u.text)}</div>` : ''}</div></li>`;
    }).join('');
    const ch = i.channel || '';
    d.querySelector('.inc-drawer').innerHTML = `<div class="modal-header"><span>${sevBadge(i.severity)} <b>${_incEsc(i.host || '')}</b></span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">
            <div class="inc-d-text">${_incEsc(i.text || '')}</div>
            <dl class="inc-d-meta">
                <dt>${t('inc_channel')}</dt><dd>${_incEsc(t('mynotify_cat_' + (['security', 'agent', 'root', 'autonomy', 'maintenance', 'prediction', 'seccenter'].includes(ch) ? ch : 'infra')))}</dd>
                <dt>${t('inc_detector')}</dt><dd>${_incEsc(i.plugin_label || i.plugin || '—')}${i.plugin && i.plugin_label && i.plugin_label !== i.plugin ? ` <code style="opacity:.6;font-size:.8em;">${_incEsc(i.plugin)}</code>` : ''}</dd>
                <dt>${t('inc_first_seen')}</dt><dd>${timeHtml(i.first_seen)}</dd>
                <dt>${t('inc_last_seen')}</dt><dd>${timeHtml(i.last_seen)}</dd>
                <dt>${t('inc_count')}</dt><dd>${i.count || 1}×</dd>
            </dl>
            ${i.key ? `<div class="inc-d-actions">
                <button type="button" class="btn btn-sm" onclick="_resolveIssue('${kb64}')"><i class="fa-solid fa-circle-check"></i> ${t('sv_mark_resolved')}</button>
                <button type="button" class="btn btn-sm" onclick="typeof _analyzeIssue==='function'&&_analyzeIssue('${kb64}')"><i class="fa-solid fa-brain"></i> ${t('inc_analyze')}</button>
                <button type="button" class="btn btn-sm" onclick="_ignoreIssue('${kb64}')"><i class="fa-solid fa-eye-slash"></i> ${t('sv_ignore_permanently')}</button>
                <button type="button" class="btn btn-sm btn-danger" onclick="_deleteIssue('${kb64}')"><i class="fa-solid fa-trash"></i> ${t('sv_delete_record')}</button>
            </div>` : ''}
            ${_incAlertLinks(i.text)}
            ${_incCfgHint(data.config_hint)}
            <div class="sec-title">${t('inc_timeline')}</div>
            ${axis ? `<ol class="inc-timeline">${axis}</ol>` : `<div class="muted">${t('inc_no_events')}</div>`}
        </div>`;
}

// ── Link to Alert ───────────────────────────────────────────────────────────
// When Sentinel Alert's address is configured (alert_url), every IP address in the finding text gets
// a button that opens that address in Alert (its intel window and, for an attacker, its place on the globe).
function _incAlertLinks(text) {
    const base = (document.querySelector('meta[name="alert-url"]') || {}).content;
    if (!base || !/^https?:\/\//i.test(base)) return '';
    const ips = [...new Set(String(text || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])]
        .filter(ip => ip.split('.').every(n => +n <= 255)).slice(0, 3);
    if (!ips.length) return '';
    return `<div class="inc-d-actions">${ips.map(ip =>
        `<a class="btn btn-sm" href="${_incEsc(base.replace(/\/+$/, ''))}/#ip/${encodeURIComponent(ip)}" target="_blank" rel="noopener">` +
        `<i class="fa-solid fa-up-right-from-square"></i> ${t('inc_in_alert')} ${_incEsc(ip)}</a>`).join('')}</div>`;
}

// ── Deep link from other tools (Alert) ──────────────────────────────────────
// `#find/<text>` opens the incident list filtered by that text (an address, a host, a detector).
// Only the filter is set; nothing is sent anywhere. The hash is removed so a reload does not repeat it.
function _incDeepLink() {
    const m = location.hash.match(/^#find\/(.+)$/);
    if (!m) return;
    let q;
    try { q = decodeURIComponent(m[1]).slice(0, 120); } catch (e) { return; }
    history.replaceState(null, '', location.pathname + location.search);
    openIssuesModal('all');
    let tries = 0;
    const apply = () => {
        const el = document.getElementById('issues-filter-input');
        const body = document.getElementById('dedicated-modal-body');
        if (el && body && body.children.length && !body.querySelector('.skeleton-row')) {
            el.value = q;
            if (typeof filterIssueCards === 'function') filterIssueCards(q);
        } else if (tries++ < 25) setTimeout(apply, 300);
    };
    setTimeout(apply, 400);
}
window.addEventListener('load', () => setTimeout(_incDeepLink, 800));
window.addEventListener('hashchange', _incDeepLink);
