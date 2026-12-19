// UI basics shared by all scripts (loaded right after i18n.js):
// toasts, times, severity and keyboard in modals.

// ── Toasty ──────────────────────────────────────────────────────────────────
// Before: showToast did not exist (calls silently vanished or threw ReferenceError)
// and _showToast had a single bubble that the next message overwrote.
// Supported call forms:
//   showToast(message)                    showToast(message, 'success'|'error'|'warning'|'info')
//   showToast(title, text, type)          showToast({title, body, type, action: {label, fn}, timeout})
const _TOAST_TYPES = { success: 'fa-circle-check', error: 'fa-circle-xmark', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };

function showToast(a, b, c) {
    let o;
    if (a && typeof a === 'object') o = a;
    else if (c !== undefined || (b && !_TOAST_TYPES[b])) o = { title: a, body: b, type: c };
    else o = { body: a, type: b };
    const itemType = _TOAST_TYPES[o.type] ? o.type : 'info';
    let box = document.getElementById('toast-stack');
    if (!box) {
        box = document.createElement('div');
        box.id = 'toast-stack';
        box.setAttribute('aria-live', 'polite');
        document.body.appendChild(box);
    }
    const el = document.createElement('div');
    el.className = 'toast toast-' + itemType;
    el.setAttribute('role', itemType === 'error' ? 'alert' : 'status');
    const esc = s => String(s ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
    el.innerHTML = `<i class="fa-solid ${_TOAST_TYPES[itemType]} toast-ic"></i>
        <div class="toast-txt">${o.title ? `<b>${esc(o.title)}</b>` : ''}${o.body ? `<span>${esc(o.body)}</span>` : ''}</div>
        ${o.action ? `<button type="button" class="toast-act">${esc(o.action.label)}</button>` : ''}
        <button type="button" class="toast-x" aria-label="${esc(typeof t === 'function' ? t('close') : 'Close')}">&times;</button>`;
    const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 200); };
    el.querySelector('.toast-x').onclick = close;
    if (o.action) el.querySelector('.toast-act').onclick = () => { try { o.action.fn(); } finally { close(); } };
    box.appendChild(el);
    while (box.children.length > 4) box.firstElementChild.remove();
    const duration = o.timeout ?? (itemType === 'error' ? 7000 : (o.action ? 10000 : 4000));
    if (duration > 0) setTimeout(close, duration);
    return { close: close };
}
const _showToast = (msg, type) => showToast(msg, type === 'success' ? 'success' : (type || 'error'));

// ── Times ───────────────────────────────────────────────────────────────────
// Relative time ("5 min ago") and exact time in the title; <time data-rel>
// recalculates itself every minute.
function fmtRel(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    const s = (d.getTime() - Date.now()) / 1000;
    const loc = (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en' : 'cs';
    let rtf;
    try { rtf = new Intl.RelativeTimeFormat(loc, { numeric: 'auto', style: 'short' }); } catch (e) { return d.toLocaleString(); }
    const a = Math.abs(s);
    if (a < 45) return rtf.format(Math.round(s), 'second');
    if (a < 2700) return rtf.format(Math.round(s / 60), 'minute');
    if (a < 79200) return rtf.format(Math.round(s / 3600), 'hour');
    if (a < 86400 * 26) return rtf.format(Math.round(s / 86400), 'day');
    return typeof fmtTs === 'function' ? fmtTs(iso) : d.toLocaleString();
}

function timeHtml(iso) {
    if (!iso) return '—';
    const exact = typeof fmtTs === 'function' ? fmtTs(iso) : String(iso);
    return `<time data-rel datetime="${String(iso).replace(/"/g, '')}" title="${exact}">${fmtRel(iso)}</time>`;
}

setInterval(() => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
}, 60000);
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
});

// ── Severity ────────────────────────────────────────────────────────────────
// Color + icon + text: severity must not be carried by color alone (color blindness).
const _SEV_ICONS = { critical: 'fa-skull-crossbones', high: 'fa-triangle-exclamation', medium: 'fa-circle-exclamation', low: 'fa-circle-info', info: 'fa-circle-info' };

function sevBadge(sev) {
    const s = String(sev || 'low').toLowerCase();
    const k = _SEV_ICONS[s] ? s : 'low';
    const txt = typeof t === 'function' ? t('sev_' + k) : k;
    return `<span class="sev sev-${k}"><i class="fa-solid ${_SEV_ICONS[k]}" aria-hidden="true"></i>${txt}</span>`;
}

// ── Keyboard in modals ──────────────────────────────────────────────────────
// Esc closes the topmost window with its own button (that also stops its
// refresh intervals — a plain display:none would leave them running), Tab
// stays inside the window and after closing focus returns to where it came from.
function _openModals() {
    return [...document.querySelectorAll('.modal-overlay, .docs-modal')]
        .filter(m => m.offsetParent !== null || getComputedStyle(m).display !== 'none')
        .filter(m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden');
}

function _topmost() {
    const o = _openModals();
    if (!o.length) return null;
    return o.sort((a, b) => (parseInt(getComputedStyle(a).zIndex) || 0) - (parseInt(getComputedStyle(b).zIndex) || 0)
        || (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1)).pop();
}

function _closeModalTop(m) {
    const btn = m.querySelector('[data-close], .modal-header .fa-times, .modal-header .fa-xmark, .modal-header [onclick*="close" i], .docs-close');
    if (btn) btn.click();
    else m.style.display = 'none';
}

const _FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

document.addEventListener('keydown', e => {
    const m = _topmost();
    if (!m) return;
    if (e.key === 'Escape') {
        // Dropdown menus and search handle Esc themselves.
        if (e.target.closest && e.target.closest('.hdr-menu, .docs-results')) return;
        e.preventDefault();
        // An older handler in script-ui.js also closes the topmost window — without
        // this a single Esc would close two windows at once.
        e.stopImmediatePropagation();
        _closeModalTop(m);
    } else if (e.key === 'Tab') {
        const elements = [...m.querySelectorAll(_FOCUSABLE)].filter(el => el.offsetParent !== null);
        if (!elements.length) return;
        const first = elements[0], last = elements[elements.length - 1];
        if (!m.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
        else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
});

// Focus return: the last element outside modals is remembered; when no modal
// is open and focus fell to body, it goes back there.
let _focusBefore = null;
document.addEventListener('focusin', e => {
    if (!e.target.closest || !e.target.closest('.modal-overlay, .docs-modal')) _focusBefore = e.target;
});
setInterval(() => {
    if (!_openModals().length && document.activeElement === document.body && _focusBefore && document.contains(_focusBefore)) {
        try { _focusBefore.focus({ preventScroll: true }); } catch (e) {}
        _focusBefore = null;
    }
}, 400);

// Replacement for window.alert(): does not block the window and on a phone does not look like
// a system message. An error is recognised by its text.
function _uiAlert(msg) {
    const s = String(msg ?? '');
    showToast(s, /chyb|error|selhal|fail|nelze|neplatn|nepoda|denied|zamítnut|odepřen|invalid/i.test(s) ? 'error' : 'info');
}

// ── Back = close window (14) ────────────────────────────────────────────────
// Opening a modal adds a history entry; the system Back (Android, gesture,
// browser button) closes the topmost window instead of leaving the application.
// Closing with the cross removes the entry so the history does not pile up.
(function () {
    let opened = 0, ignorePop = 0, closingFromPop = false;
    const state = new WeakMap();
    const isVisible = m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden';

    function change(m) {
        const ted = isVisible(m), previous = state.get(m) || false;
        if (ted === previous) return;
        state.set(m, ted);
        if (ted) {
            opened++;
            history.pushState({ sentinelModal: opened }, '', location.href);
        } else if (opened > 0) {
            opened--;
            // Go back only when the current entry is ours and no return is pending yet.
            // Otherwise another history.back() (e.g. two windows closed quickly one after
            // the other, or a window that did not create an entry) would leave the application
            // to the previous page — the login form, which looked like
            // a logout. An entry that is not removed does no harm: Back on it closes nothing.
            if (!closingFromPop && ignorePop === 0 && history.state && history.state.sentinelModal) {
                ignorePop++; history.back();
            }
        }
    }

    window.addEventListener('popstate', () => {
        if (ignorePop > 0) { ignorePop--; return; }
        const m = _topmost();
        if (!m) return;
        closingFromPop = true;
        try { _closeModalTop(m); change(m); } finally { closingFromPop = false; }
    });

    function watch(m) {
        if (m._sentinelSleduje) return;
        m._sentinelSleduje = true;
        // Default "closed" and evaluate right away: a modal created at runtime is
        // often shown before the observer starts watching it — otherwise
        // opening it would not create an entry and Back would leave the application.
        state.set(m, false);
        change(m);
        new MutationObserver(() => change(m)).observe(m, { attributes: true, attributeFilter: ['style', 'class'] });
    }
    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('.modal-overlay, .docs-modal').forEach(watch);
        // Modals created at runtime (document.createElement) are added automatically.
        new MutationObserver(muts => muts.forEach(mu => mu.addedNodes.forEach(n => {
            if (n.nodeType === 1 && n.matches && n.matches('.modal-overlay, .docs-modal')) watch(n);
        }))).observe(document.body, { childList: true });
    });
})();

// ── Stage 6 (32): PWA — install to desktop/phone ────────────────────────────
// The service worker caches only versioned static files; never HTML or API.
if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
}

// Locale for date and time by UI language (previously hard-coded cs-CZ even in English).
function _uiLoc() { return (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en-GB' : 'cs-CZ'; }
