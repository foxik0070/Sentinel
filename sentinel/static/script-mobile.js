// Phone: bottom bar, incident overview, gestures on cards, keyboard.
// None of this has any effect on desktop (the bar is hidden in CSS, gestures only on touch).

function _mobIsPhone() { return window.innerWidth <= 768; }

// ── Bottom bar ──────────────────────────────────────────────────────────────
function _mobActive(id) {
    document.querySelectorAll('#mob-nav button').forEach(b => b.classList.toggle('on', b.id === id));
}

function _mobChat() {
    _mobActive('mob-chat');
    document.querySelectorAll('.modal-overlay, .docs-modal').forEach(m => {
        if (getComputedStyle(m).display !== 'none') _closeModalTop(m);
    });
    const p = document.getElementById('tools-panel');
    if (p && p.classList.contains('open') && typeof toggleMobileMenu === 'function') toggleMobileMenu();
    document.getElementById('user-input')?.focus({ preventScroll: true });
}

function _mobTools() {
    _mobActive('mob-tools');
    if (typeof toggleMobileMenu === 'function') toggleMobileMenu();
}

function _mobAgents() {
    _mobActive('mob-agents');
    if (typeof openAgentManager === 'function') openAgentManager();
}

// Counts and channels are taken from the badges in the top bar (same data, no extra request).
const _MOB_CHANNELS = [
    ['security', 'security-status-indicator', 'fa-shield-halved', 'security_records'],
    ['agent', 'agent-status-indicator', 'fa-server', 'agent_records'],
    ['infra', 'status-indicator', 'fa-file-lines', 'log_records'],
    ['root', 'root-status-indicator', 'fa-user-secret', 'root_records'],
    ['rt', 'rt-status-indicator', 'fa-ticket', 'rt_tickets'],
];

function _mobCount(id) {
    const el = document.getElementById(id);
    if (!el || getComputedStyle(el).display === 'none') return null;
    const n = parseInt((el.querySelector('span')?.textContent || '').replace(/\D/g, ''), 10);
    return isNaN(n) ? 0 : n;
}

function _mobIncidents() {
    _mobActive('mob-issues');
    let m = document.getElementById('mob-issues-sheet');
    if (!m) {
        m = document.createElement('div');
        m.id = 'mob-issues-sheet'; m.className = 'modal-overlay';
        m.onclick = e => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const rows = _MOB_CHANNELS.map(([channel, id, icon, keyStr]) => {
        const n = _mobCount(id);
        if (n === null) return '';
        return `<button type="button" class="mob-row" onclick="document.getElementById('mob-issues-sheet').style.display='none';openIssuesModal('${channel}')">
            <i class="fa-solid ${icon}"></i><span>${t(keyStr)}</span><b class="${n ? 'mob-n-on' : ''}">${n}</b><i class="fa-solid fa-chevron-right muted"></i></button>`;
    }).join('');
    const all = `<button type="button" class="mob-row" onclick="document.getElementById('mob-issues-sheet').style.display='none';openIncidents()">
        <i class="fa-solid fa-list-check"></i><span><b>${t('inc_all_title')}</b></span><i class="fa-solid fa-chevron-right muted"></i></button>`;
    m.innerHTML = `<div class="modal mob-sheet">
        <div class="modal-header"><span><i class="fa-solid fa-triangle-exclamation" style="color:var(--accent)"></i> ${t('mob_issues')}</span>
        <i class="fa-solid fa-times" data-close onclick="document.getElementById('mob-issues-sheet').style.display='none'"></i></div>
        <div class="modal-body">${all}${rows}</div></div>`;
    m.style.display = 'flex';
}

function _mobSum() {
    const n = _MOB_CHANNELS.reduce((s, [, id]) => s + (_mobCount(id) || 0), 0);
    const el = document.getElementById('mob-issues-n');
    if (el) { el.textContent = n > 99 ? '99+' : String(n); el.style.display = n ? '' : 'none'; }
}
setInterval(_mobSum, 5000);
document.addEventListener('DOMContentLoaded', () => setTimeout(_mobSum, 3000));

// ── Gestures on issue cards ─────────────────────────────────────────────────
// Swipe right = resolve, left = ignore. Touch only and horizontal
// movement only — vertically the list still scrolls normally.
(function () {
    let card = null, x0 = 0, y0 = 0, dx = 0, dir = null;
    const THRESHOLD = 90;
    document.addEventListener('touchstart', e => {
        const k = e.target.closest && e.target.closest('[data-issue-card]');
        if (!k || e.target.closest('button, a, input, textarea, select, .issue-menu')) return;
        card = k; x0 = e.touches[0].clientX; y0 = e.touches[0].clientY; dx = 0; dir = null;
    }, { passive: true });
    document.addEventListener('touchmove', e => {
        if (!card) return;
        const mx = e.touches[0].clientX - x0, my = e.touches[0].clientY - y0;
        if (dir === null && (Math.abs(mx) > 12 || Math.abs(my) > 12)) dir = Math.abs(mx) > Math.abs(my) ? 'h' : 'v';
        if (dir !== 'h') return;
        dx = mx;
        card.style.transform = `translateX(${dx}px)`;
        card.classList.toggle('swipe-ok', dx > THRESHOLD);
        card.classList.toggle('swipe-ign', dx < -THRESHOLD);
    }, { passive: true });
    document.addEventListener('touchend', () => {
        if (!card) return;
        const k = card, key = k.getAttribute('data-issue-key');
        card = null;
        k.style.transition = 'transform .18s';
        k.style.transform = '';
        setTimeout(() => { k.style.transition = ''; k.classList.remove('swipe-ok', 'swipe-ign'); }, 200);
        if (dir !== 'h' || !key) return;
        if (dx > THRESHOLD && typeof _resolveIssue === 'function') _resolveIssue(key);
        else if (dx < -THRESHOLD && typeof _ignoreIssue === 'function') _ignoreIssue(key);
    });
})();

// ── Keyboard on a phone ─────────────────────────────────────────────────────
// While it is open the bottom bar disappears so the input field stays above it.
if (window.visualViewport) {
    const upd = () => {
        const kb = window.innerHeight - window.visualViewport.height > 150;
        document.body.classList.toggle('kb-open', kb && _mobIsPhone());
    };
    window.visualViewport.addEventListener('resize', upd);
}
