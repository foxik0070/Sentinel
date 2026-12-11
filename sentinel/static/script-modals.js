// --- DEDICATED ISSUES MODAL MANAGER ---
let dedicatedIssuesInterval = null;
let currentOpenChannel = null;

async function openIssuesModal(channel) {
    // 390: návrat do issues = konec breadcrumb stopy
    if (typeof _navClear === 'function') _navClear();
    const modal = document.getElementById('dedicated-issues-modal');
    const titleEl = document.getElementById('dedicated-modal-title');

    if (channel === 'root_audit') {
        // root_audit je vlastní modal, ne kanál issues — currentOpenChannel
        // se dřív nastavil na pseudo-kanál a běžící 3s interval dál tloukl
        // na /api/modal_issues/root_audit; navazující akce (delete_all,
        // AI souhrn, drag pořadí) pak pracovaly se špatným kanálem
        if (typeof dedicatedIssuesInterval !== 'undefined' && dedicatedIssuesInterval) {
            clearInterval(dedicatedIssuesInterval);
            dedicatedIssuesInterval = null;
        }
        if (modal) modal.style.display = 'none';
        currentOpenChannel = null;
        openRootAudit(); 
        if (window.innerWidth <= 768 && document.getElementById('tools-panel').style.left === '0px') { 
            toggleMobileMenu(); 
        } 
        return; 
    }

    currentOpenChannel = channel;
    modal.style.display = 'flex';
    if (channel === 'agent') titleEl.innerHTML = `<i class='fa-solid fa-server' style='color:var(--accent)'></i> ${t('issues_title_agent')}`;
    if (channel === 'root') titleEl.innerHTML = `<i class='fa-solid fa-user-secret' style='color:#ffc107'></i> ${t('issues_title_root')}`;
    if (channel === 'security') titleEl.innerHTML = `<i class='fa-solid fa-shield-halved' style='color:var(--error)'></i> ${t('issues_title_security')}`;
    if (channel === 'infra') titleEl.innerHTML = `<i class='fa-solid fa-file-lines' style='color:var(--accent)'></i> ${t('issues_title_infra')}`;
    if (channel === 'rt') titleEl.innerHTML = `<i class='fa-solid fa-ticket' style='color:#0078d4'></i> ${t('md_rt_title')}`;

    // Sync notify bell button
    _syncChannelNotifyBtn(channel);

    // Load and refresh every 3 seconds
    refreshModalIssuesContent(false);
    if (dedicatedIssuesInterval) clearInterval(dedicatedIssuesInterval);
    dedicatedIssuesInterval = setInterval(() => refreshModalIssuesContent(true), 3000);
}

async function deleteAllInChannel() {
    if (!currentOpenChannel) return;
    if (!confirm(t('md_confirm_delete_channel', {channel: currentOpenChannel}))) return;
    try {
        const res = await fetch(`/api/issues/delete_all/${currentOpenChannel}`, {method: 'POST'});
        const d = await res.json();
        if (d.status === 'ok') {
            refreshModalIssuesContent(false);
        } else {
            _uiAlert(t('api_comm_error') + ' ' + (d.message || ''));
        }
    } catch(e) { _uiAlert(t('api_error')); }
}

function closeIssuesModal() {
    document.getElementById('dedicated-issues-modal').style.display = 'none';
    if (dedicatedIssuesInterval) clearInterval(dedicatedIssuesInterval);
    currentOpenChannel = null;
    if (_bulkMode) { _bulkMode = false; _bulkSelected.clear(); }
    _showSnoozed = false;
    _rtActiveQueue = 'all';
    const fi = document.getElementById('issues-filter-input');
    if (fi) fi.value = '';
    const bar = document.getElementById('bulk-action-bar');
    if (bar) bar.style.display = 'none';
    const sd = document.getElementById('snooze-dropdown');
    if (sd) sd.remove();
}

async function refreshModalIssuesContent(isAuto = false) {
    if (!currentOpenChannel) return;
    const bodyEl = document.getElementById('dedicated-modal-body');

    // Nepřepisovat pokud uživatel pracuje (focus v inputu, picker otevřen, drag aktivní)
    if (isAuto) {
        const focusedInput = bodyEl && bodyEl.contains(document.activeElement) && ['INPUT','TEXTAREA'].includes(document.activeElement.tagName);
        const anyInputWithText = bodyEl && [...bodyEl.querySelectorAll('input[type="text"],input:not([type]),textarea')].some(el => el.value.trim().length > 0);
        const openPicker = bodyEl && bodyEl.querySelector('[id^="lc-picker-"][style*="flex"], [id^="snooze-dropdown"]');
        // 395: rozbalený inline detail — nepřepisovat, uživatel čte
        const openDetail = bodyEl && bodyEl.querySelector('[id^="inline-detail-"][style*="display: block"], [id^="inline-detail-"][style*="display:block"]');
        // AI výsledky (souhrn/korelace/clustery) žijí uvnitř modal-body a AI běží
        // desítky sekund až minuty — bez tohohle je auto-refresh po 3 s smazal
        // dřív, než se stihly zobrazit.
        const aiResult = bodyEl && bodyEl.querySelector('#batch-ai-result, #correlate-ai-result, #auto-cluster-result');
        const openSelect = bodyEl && bodyEl.contains(document.activeElement) && document.activeElement.tagName === 'SELECT';
        // 395: otevřená nabídka akcí — uživatel vybírá, co s issue udělat.
        // Bez tohohle ji překreslení po 3 s zavřelo dřív, než stihl kliknout.
        const openMenu = bodyEl && bodyEl.querySelector('.issue-menu[style*="display: block"], .issue-menu[style*="display:block"]');
        if (focusedInput || anyInputWithText || openPicker || openDetail || aiResult || openSelect || openMenu) return;
    }

    if (!isAuto) {
        // 392: skeleton placeholdery místo spinneru (vnímaná rychlost)
        bodyEl.innerHTML = '<div class="skeleton-row"></div>'.repeat(5);
    }
    
    try {
        const snoozeParam = _showSnoozed ? '?snoozed=1' : '';
        const res = await fetch(`/api/modal_issues/${currentOpenChannel}${snoozeParam}${snoozeParam ? '&' : '?'}lang=${encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs')}`);
        const data = await res.json();
        // Update snooze button label with live count
        const snoozeBtn = document.getElementById('show-snoozed-btn');
        if (snoozeBtn && data.snoozed_count !== undefined) {
            snoozeBtn.title = _showSnoozed
                ? t('md_hide_snoozed')
                : t('md_show_snoozed', {n: data.snoozed_count});
            snoozeBtn.style.display = (data.snoozed_count > 0 || _showSnoozed) ? '' : 'none';
        }
        if (data.html) {
            // Zapamatovat open/closed stav VŠECH skupin před přepsáním HTML
            const openGroups   = new Set();
            const closedGroups = new Set();
            bodyEl.querySelectorAll('details[data-group-key]').forEach(d => {
                const key = d.dataset.groupKey;
                if (!key) return;
                if (d.open) openGroups.add(key);
                else        closedGroups.add(key);
            });
            // Rozepsany inline komentar: radek se vykresluje zavreny, takze by
            // ho obnova kazde 3 s zavrela i s napsanym textem. Zapamatovat.
            const openComments = [];
            bodyEl.querySelectorAll('[id^="ic-"]').forEach(box => {
                if (box.id.startsWith('ic-inp-') || box.id.startsWith('ic-msg-')) return;
                if (box.style.display === 'none' || !box.style.display) return;
                const kb = box.id.slice(3);
                const inp = document.getElementById(`ic-inp-${kb}`);
                openComments.push({
                    kb,
                    text: inp ? inp.value : '',
                    focused: !!inp && document.activeElement === inp,
                    caret: inp ? inp.selectionStart : 0,
                });
            });
            const prevScroll = bodyEl.scrollTop;
            const scrollables = [];
            bodyEl.querySelectorAll('[style*="overflow-y"]').forEach(el => {
                if (el.scrollTop > 0) {
                    const gk = el.closest('[data-group-key]');
                    if (gk) scrollables.push({key: gk.dataset.groupKey, top: el.scrollTop});
                }
            });
            bodyEl.innerHTML = data.html;
            // Obnovit stav: explicitně otevřené → open, explicitně zavřené → closed
            // (nové elementy ponechají HTML default)
            if (openGroups.size || closedGroups.size) {
                bodyEl.querySelectorAll('details[data-group-key]').forEach(d => {
                    const key = d.dataset.groupKey;
                    if (!key) return;
                    if (openGroups.has(key))   d.open = true;
                    else if (closedGroups.has(key)) d.open = false;
                });
            }
            openComments.forEach(c => {
                const box = document.getElementById(`ic-${c.kb}`);
                if (!box) return;   // issue mezitim zmizelo ze seznamu
                box.style.display = 'block';
                const inp = document.getElementById(`ic-inp-${c.kb}`);
                if (!inp) return;
                inp.value = c.text;
                if (c.focused) {
                    inp.focus();
                    try { inp.setSelectionRange(c.caret, c.caret); } catch (e) {}
                }
            });
            bodyEl.scrollTop = prevScroll;
            scrollables.forEach(s => {
                const grp = bodyEl.querySelector(`[data-group-key="${s.key}"] [style*="overflow-y"]`);
                if (grp) grp.scrollTop = s.top;
            });
            // Re-apply filter if active
            const filterVal = document.getElementById('issues-filter-input')?.value || '';
            if (filterVal) filterIssueCards(filterVal);
            if (currentOpenChannel === 'rt' && _rtActiveQueue !== 'all') _rtApplyFilter();
            // Re-inject checkboxes if bulk mode is on
            if (_bulkMode) {
                _injectBulkCheckboxes();
                const cnt = document.getElementById('bulk-count');
                if (cnt) cnt.textContent = t('selected_count', {count: _bulkSelected.size});
            }
            // Update comment count badges
            loadCommentCounts();
            // 009: Collapsed/expanded cards — klik na hlavičku (ne na tlačítka) toggleuje stav
            bodyEl.querySelectorAll('[data-issue-card]').forEach(card => {
                card.addEventListener('click', (e) => {
                    if (e.target.closest('button,i,a,input,select,.issue-drag-handle')) return;
                    card.classList.toggle('collapsed');
                });
            });
            // 003: Drag & drop reorder via SortableJS
            if (typeof Sortable !== 'undefined') {
                _initIssueSortable(bodyEl);
            }
            // 223: Swipe gestures na mobilu
            _initSwipeGestures(bodyEl);
        }
    } catch (e) {
        if (!isAuto) {
            bodyEl.innerHTML = `<div style='color:var(--error); text-align:center; padding:20px;'>${t('api_sentinel_error')}</div>`;
        }
    }
}

let _issueSortables = [];

function _initIssueSortable(container) {
    // Destroy previous instances
    _issueSortables.forEach(s => s.destroy());
    _issueSortables = [];

    // Sort top-level flat cards directly in container
    const flatCards = [...container.children].filter(el => el.dataset.issueCard);
    if (flatCards.length > 1) {
        _issueSortables.push(Sortable.create(container, {
            handle: '.issue-drag-handle',
            animation: 150,
            filter: 'details',
            onEnd: _saveIssueOrder,
        }));
    }
    // Sort cards inside <details> groups
    container.querySelectorAll('details > div').forEach(groupDiv => {
        const cards = groupDiv.querySelectorAll('[data-issue-card]');
        if (cards.length > 1) {
            _issueSortables.push(Sortable.create(groupDiv, {
                handle: '.issue-drag-handle',
                animation: 150,
                onEnd: _saveIssueOrder,
            }));
        }
    });
}

async function _saveIssueOrder() {
    const bodyEl = document.getElementById('dedicated-modal-body');
    if (!bodyEl || !currentOpenChannel) return;
    const keys = [...bodyEl.querySelectorAll('[data-issue-key]')].map(el => el.dataset.issueKey);
    try {
        await fetch('/api/issues/reorder', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({channel: currentOpenChannel, order: keys})
        });
    } catch(e) { /* silent */ }
}

let pendingActionsInterval = null;

function openPendingActionsModal() {
    document.getElementById('pending-actions-modal').style.display = 'flex';
    loadPendingActions(false);
    if (pendingActionsInterval) clearInterval(pendingActionsInterval);
    pendingActionsInterval = setInterval(() => loadPendingActions(true), 5000);
}

function closePendingActionsModal() {
    document.getElementById('pending-actions-modal').style.display = 'none';
    if (pendingActionsInterval) clearInterval(pendingActionsInterval);
}

// ---- Browser Push Notifications ----
let _pushEnabled = localStorage.getItem('sentinel_push') === '1';
let _lastAlertCount = -1;

function _initPushBtn() {
    const btn = document.getElementById('notification-btn');
    if (!btn) return;
    if (!('Notification' in window)) { btn.style.display = 'none'; return; }
    _updatePushBtn();
}

function _updatePushBtn() {
    const btn = document.getElementById('notification-btn');
    if (!btn) return;
    if (_pushEnabled && Notification.permission === 'granted') {
        btn.className = 'fa-solid fa-bell icon-btn-header';
        btn.title = t('md_push_on_title');
        btn.style.color = 'var(--accent)';
    } else {
        btn.className = 'fa-regular fa-bell-slash icon-btn-header';
        btn.title = t('md_push_off_title');
        btn.style.color = '';
    }
}

async function toggleNotifications() {
    if (!('Notification' in window)) { _uiAlert(t('md_push_unsupported')); return; }
    if (_pushEnabled) {
        _pushEnabled = false;
        localStorage.setItem('sentinel_push', '0');
        _updatePushBtn();
        return;
    }
    const perm = await Notification.requestPermission();
    if (perm === 'granted') {
        _pushEnabled = true;
        localStorage.setItem('sentinel_push', '1');
        new Notification('Sentinel Commander', {body: t('md_push_enabled'), icon: '/favicon.ico'});
    } else {
        _uiAlert(t('md_push_denied'));
    }
    _updatePushBtn();
}

function _checkPushNotification(d) {
    if (!_pushEnabled || Notification.permission !== 'granted') return;
    const total = (d.issues||0) + (d.agent_issues||0) + (d.security_issues||0);
    if (_lastAlertCount !== -1 && total > _lastAlertCount) {
        const diff = total - _lastAlertCount;
        new Notification(t('md_push_new_alert'), {
            body: t(diff > 1 ? 'md_push_new_many' : 'md_push_new_one', {n: diff, total}),
            icon: '/favicon.ico',
            tag: 'sentinel-alert',
            renotify: true
        });
    }
    _lastAlertCount = total;
}

if (document.readyState !== 'loading') _initPushBtn();
else document.addEventListener('DOMContentLoaded', _initPushBtn);

// ---- Issue Re-analyze ----
async function _reanalyzeIssue(kb64) {
    const body = document.getElementById('dedicated-modal-body');
    const existingPanel = document.getElementById('reanalyze-panel');
    if (existingPanel) existingPanel.remove();
    const panel = document.createElement('div');
    panel.id = 'reanalyze-panel';
    panel.style.cssText = 'background:rgba(0,120,212,.07);border:1px solid rgba(0,120,212,.3);border-radius:6px;padding:12px;margin-bottom:10px;font-size:.85em;';
    panel.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> AI re-analyzuje…';
    if (body) body.insertAdjacentElement('afterbegin', panel);
    try {
        const r = await fetch(`/api/issues/${encodeURIComponent(kb64)}/reanalyze`, {method:'POST'});
        const d = await r.json();
        panel.innerHTML = d.reply
            ? `<div style="margin-bottom:6px;font-size:.72em;text-transform:uppercase;color:rgba(0,120,212,.8);"><i class="fa-solid fa-rotate-right"></i> ${t('md_reanalysis')} — ${_escape(d.host||'')} [${_escape(d.plugin||'')}]</div>${d.reply}`
            : `<span style="color:var(--error);">${t('md_error_detail', {msg: d.error||'?'})}</span>`;
    } catch(e) { panel.innerHTML = `<span style="color:var(--error);">${t('md_network_error_detail', {msg: e})}</span>`; }
}

// ---- Config History ----
async function openConfigHistory() {
    const modal = document.getElementById('config-history-modal');
    if (!modal) return;
    modal.style.display = 'flex';
    const list = document.getElementById('config-hist-list');
    const content = document.getElementById('config-hist-content');
    list.innerHTML = `<div style="color:var(--text-muted);font-size:.82em;padding:4px;">${t('loading')}</div>`;
    content.textContent = '';
    try {
        const r = await fetch('/api/config/history');
        const d = await r.json();
        const hist = d.history || [];
        if (!hist.length) {
            list.innerHTML = `<div style="color:var(--text-muted);font-size:.82em;padding:4px;">${t('md_no_snapshots')}<br><small>${t('md_no_snapshots_hint')}</small></div>`;
            return;
        }
        list.innerHTML = hist.map((h, i) => `<div onclick="_loadConfigSnapshot(${h.id})" style="padding:8px;cursor:pointer;border-bottom:1px solid var(--border);font-size:.8em;${i===0?'background:rgba(0,120,212,.1);':''}">
            <div style="color:var(--text-muted);font-size:.75em;">${fmtTs((h.timestamp||''))}</div>
            <div style="font-family:monospace;font-size:.78em;color:var(--accent);">${h.hash.slice(0,8)}</div>
        </div>`).join('');
        // Načíst první automaticky
        _loadConfigSnapshot(hist[0].id);
    } catch(e) { list.innerHTML = `<div style="color:var(--error);font-size:.82em;">${t('md_error_detail', {msg: e})}</div>`; }
}

async function _loadConfigSnapshot(id) {
    const content = document.getElementById('config-hist-content');
    content.textContent = t('loading');
    try {
        const r = await fetch(`/api/config/history/${id}`);
        const d = await r.json();
        content.textContent = d.content || d.error || '?';
    } catch(e) { content.textContent = t('md_error_detail', {msg: e}); }
}

// ---- Favicon Badge ----
let _faviconCanvas = null, _faviconCtx = null, _faviconImg = null, _faviconEl = null;
function _initFavicon() {
    _faviconEl = document.querySelector("link[rel*='icon']") || document.createElement('link');
    _faviconEl.type = 'image/png'; _faviconEl.rel = 'icon';
    document.head.appendChild(_faviconEl);
    _faviconCanvas = document.createElement('canvas');
    _faviconCanvas.width = 32; _faviconCanvas.height = 32;
    _faviconCtx = _faviconCanvas.getContext('2d');
    _faviconImg = new Image();
    _faviconImg.src = _faviconEl.href || '/favicon.ico';
}
function _updateFaviconBadge(count) {
    if (!_faviconCtx) _initFavicon();
    const ctx = _faviconCtx;
    ctx.clearRect(0, 0, 32, 32);
    // Pozadí
    ctx.fillStyle = '#1a1a2e';
    ctx.beginPath(); ctx.roundRect(0,0,32,32,6); ctx.fill();
    // Shield tvar (fa-shield-halved)
    ctx.beginPath();
    ctx.moveTo(16,2); ctx.lineTo(4,7); ctx.lineTo(4,16);
    ctx.bezierCurveTo(4,23,9,28,16,30);
    ctx.bezierCurveTo(23,28,28,23,28,16);
    ctx.lineTo(28,7); ctx.closePath();
    ctx.fillStyle = count > 0 ? 'rgba(220,53,69,0.3)' : 'rgba(0,120,212,0.25)';
    ctx.fill();
    // Pravá polovina (plnější)
    ctx.beginPath();
    ctx.moveTo(16,2); ctx.lineTo(28,7); ctx.lineTo(28,16);
    ctx.bezierCurveTo(28,23,23,28,16,30); ctx.closePath();
    ctx.fillStyle = count > 0 ? 'rgba(220,53,69,0.7)' : 'rgba(0,120,212,0.7)';
    ctx.fill();
    // Obrys
    ctx.beginPath();
    ctx.moveTo(16,2); ctx.lineTo(4,7); ctx.lineTo(4,16);
    ctx.bezierCurveTo(4,23,9,28,16,30);
    ctx.bezierCurveTo(23,28,28,23,28,16);
    ctx.lineTo(28,7); ctx.closePath();
    ctx.strokeStyle = count > 0 ? '#dc3545' : '#0078d4';
    ctx.lineWidth = 1.5; ctx.stroke();
    if (count > 0) {
        const label = count > 99 ? '99+' : String(count);
        const r = label.length > 1 ? 9 : 7;
        _faviconCtx.fillStyle = '#dc3545';
        _faviconCtx.beginPath();
        _faviconCtx.arc(26, 6, r, 0, 2*Math.PI);
        _faviconCtx.fill();
        _faviconCtx.fillStyle = '#fff';
        _faviconCtx.font = `bold ${label.length > 1 ? 8 : 10}px sans-serif`;
        _faviconCtx.fillText(label, 26, 6);
    }
    try { _faviconEl.href = _faviconCanvas.toDataURL('image/png'); } catch {}
    // Title bar
    document.title = count > 0 ? `(${count}) Sentinel Commander` : 'Sentinel Commander';
}

// ---- Sparklines v topbar ----
let _sparklineData = {}; // metric → [values]
const _SPARKLINE_HOURS = 12;

async function _loadSparklineData() {
    try {
        const r = await fetch('/api/health/history?days=1');
        const d = await r.json();
        const hist = d.history || [];
        if (!hist.length) return;
        // Připravit data pro issues a score
        _sparklineData.issues = hist.slice(-_SPARKLINE_HOURS).map(h => h.issues);
        _sparklineData.score = hist.slice(-_SPARKLINE_HOURS).map(h => h.score);
        _drawSparklines();
    } catch {}
}

function _drawSparkline(canvasId, values, color) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !values || !values.length) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width, h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const max = Math.max(...values, 1);
    const min = Math.min(...values, 0);
    const range = max - min || 1;
    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    values.forEach((v, i) => {
        const x = (i / (values.length - 1)) * w;
        const y = h - ((v - min) / range) * (h - 2) - 1;
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();
}

function _drawSparklines() {
    if (_sparklineData.issues) _drawSparkline('sparkline-issues', _sparklineData.issues, '#dc3545');
    if (_sparklineData.score) _drawSparkline('sparkline-score', _sparklineData.score, '#4caf50');
}

// ---- RAG Reindex ----
async function reindexRag() {
    const btn = document.getElementById('rag-reindex-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Indexuji…'; }
    try {
        const r = await fetch('/api/rag/reindex', {method:'POST'});
        const d = await r.json();
        if (d.status === 'ok') {
            // Polling statusu
            const poll = setInterval(async () => {
                const sr = await fetch('/api/rag/status');
                const sd = await sr.json();
                if (btn) btn.innerHTML = `<i class="fa-solid fa-brain"></i> ${sd.status}`;
                if (sd.ready) {
                    clearInterval(poll);
                    if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-brain"></i> Re-index KB'; }
                    _uiAlert(t('md_rag_reindex_done'));
                }
            }, 2000);
        } else {
            _uiAlert(t('md_error_detail', {msg: d.error || '?'}));
        }
    } catch(e) { _uiAlert(t('md_error_detail', {msg: e})); }
    finally { if (btn && btn.innerHTML.includes('Indexuji')) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-brain"></i> Re-index KB'; } }
}

// ---- Session Management ----
async function openSessionsModal() {
    const modal = document.getElementById('sessions-modal');
    if (!modal) return;
    modal.style.display = 'flex';
    await _loadSessions();
}
function closeSessionsModal() { document.getElementById('sessions-modal').style.display = 'none'; }
async function _loadSessions() {
    const body = document.getElementById('sessions-body');
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/sessions?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        const d = await r.json();
        const sessions = d.sessions || [];
        if (!sessions.length) { body.innerHTML = `<div style="color:var(--text-muted);text-align:center;padding:20px;">${t('md_no_active_sessions')}</div>`; return; }
        body.innerHTML = `<table style="width:100%;border-collapse:collapse;font-size:.85em;">
            <thead><tr style="border-bottom:2px solid var(--border);color:var(--text-muted);">
                <th style="padding:6px 8px;text-align:left;">${t('user_col')}</th><th style="padding:6px 8px;">Role</th>
                <th style="padding:6px 8px;">IP</th><th style="padding:6px 8px;">${t('last_seen_col')}</th>
                <th style="padding:6px 8px;">${t('md_created_f')}</th><th style="padding:6px 8px;"></th>
            </tr></thead><tbody>` +
            sessions.map(s => `<tr style="border-bottom:1px solid var(--border);${s.is_current?'background:rgba(0,120,212,.08);':''}">
                <td style="padding:6px 8px;font-weight:${s.is_current?700:400};">${_escape(s.username)}${s.is_current?' <span style="color:var(--accent);font-size:.75em;">' + t('md_this_session') + '</span>':''}</td>
                <td style="padding:6px 8px;text-align:center;"><span style="background:rgba(0,120,212,.15);color:#a3cfff;border-radius:8px;padding:1px 7px;">${s.role}</span></td>
                <td style="padding:6px 8px;font-family:monospace;color:var(--text-muted);">${_escape(s.ip||'?')}${s.ip_info ? `<div style="font-family:inherit;font-size:.85em;opacity:.85;">${_escape(s.ip_info)}</div>` : ''}</td>
                <td style="padding:6px 8px;color:var(--text-muted);">${fmtTs((s.last_seen||''))}</td>
                <td style="padding:6px 8px;color:var(--text-muted);">${fmtTs((s.created_at||''))}</td>
                <td style="padding:6px 8px;">${!s.is_current?`<button onclick="_revokeSession(${s.id})" style="padding:3px 8px;background:rgba(197,15,31,.15);border:1px solid rgba(197,15,31,.4);color:#c50f1f;border-radius:4px;cursor:pointer;font-size:.8em;">Revoke</button>`:'—'}</td>
            </tr>`).join('') + '</tbody></table>';
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_error_detail', {msg: e})}</div>`; }
}
async function _revokeSession(id) {
    if (!confirm(t('md_confirm_revoke_session'))) return;
    const r = await fetch(`/api/sessions/${id}`, {method:'DELETE'});
    const d = await r.json();
    if (d.status === 'ok') await _loadSessions();
    else _uiAlert(t('md_error_detail', {msg: d.message||'?'}));
}

// ---- Bulk Acknowledge ----
async function bulkAcknowledge() {
    const keys = [..._bulkSelected];
    if (!keys.length) { _uiAlert(t('md_no_issue_selected')); return; }
    if (!confirm(t('md_confirm_bulk_ack', {n: keys.length}))) return;
    const r = await fetch('/api/issues/bulk_acknowledge', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({keys})});
    const d = await r.json();
    _bulkSelected.clear();
    refreshModalIssuesContent(false);
    if (d.acknowledged !== undefined) _uiAlert(t('md_bulk_acked', {n: d.acknowledged}));
}

// 265: Bulk CSV export vybraných issues
async function bulkExportCsv() {
    const keys = [..._bulkSelected];
    if (!keys.length) { _uiAlert(t('md_select_issues_first')); return; }
    try {
        const r = await fetch('/api/issues/export_csv', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({keys, channel: currentOpenChannel})
        });
        if (!r.ok) { _uiAlert(t('md_export_failed', {msg: 'HTTP ' + r.status})); return; }
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = `sentinel_issues_${new Date().toISOString().slice(0,10)}.csv`;
        a.click(); URL.revokeObjectURL(url);
    } catch(e) { _uiAlert(t('md_export_failed', {msg: e})); }
}

// ── 395: Inline expandace issue karty — detail bez modalu ────────────────────
async function _toggleInlineDetail(kb64) {
    const el = document.getElementById(`inline-detail-${kb64}`);
    if (!el) return;
    if (el.style.display !== 'none') { el.style.display = 'none'; return; }
    el.style.display = 'block';
    if (el.dataset.loaded) return;
    el.dataset.loaded = '1';

    const fullMsg = el.dataset.fullMsg || '';
    const firstSeen = (el.dataset.firstSeen || '').replace('T', ' ').split('.')[0];
    const occ = el.dataset.occ || '1';
    el.innerHTML = `
        <div style="word-break:break-word; white-space:pre-wrap; color:var(--text-main); margin-bottom:8px;">${fullMsg}</div>
        <div style="color:var(--text-muted); font-size:.9em; margin-bottom:6px;">
            ${t('md_first_seen')}: <b>${firstSeen || '—'}</b> · ${t('md_occurrences')}: <b>×${occ}</b></div>
        <div id="inline-tl-${kb64}" style="color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ${t('md_loading_timeline')}</div>`;

    try {
        const r = await fetch(`/api/issues/${kb64}/timeline`);
        const d = await r.json();
        const tl = (d.timeline || []).slice(-6);
        const tlEl = document.getElementById(`inline-tl-${kb64}`);
        if (!tlEl) return;
        const typeIcon = {comment: 'fa-comment', auto_remediation: 'fa-robot', action: 'fa-terminal'};
        // Rok se u udalosti z PREDCHOZIHO VYSKYTU musi ukazat. Tagy visi na
        // klici, ne na vyskytu, takze pod prosincovym incidentem svitilo
        // "06-04 06:57" — cervnove datum bez roku a bez vysvetleni.
        const _tlCas = (e) => {
            let t = e.at || '';
            if (!t) return '';
            // Cas z SQLite prichazi bez zony ("2026-06-04 06:57:31") a je v UTC.
            // Bez doplneni by ho prohlizec cetl jako MISTNI a ukazal o hodinu
            // az dve vedle — presne to, co hlida test_ui_time_format.
            if (!/[zZ]|[+-]\d{2}:?\d{2}$/.test(t)) t = t.replace(' ', 'T') + 'Z';
            return fmtTs(t);
        };
        tlEl.innerHTML = tl.length
            ? `<div style="font-size:.78em; text-transform:uppercase; letter-spacing:.05em; color:var(--text-muted); margin-bottom:4px;">Timeline</div>` +
              tl.map(e => `<div style="display:flex; gap:7px; padding:2px 0; align-items:baseline;">
                    <i class="fa-solid ${typeIcon[e.type] || 'fa-circle-info'}" style="font-size:.72em; width:12px; color:var(--accent);"></i>
                    <span style="font-size:.82em; color:var(--text-muted); flex-shrink:0;${e.earlier_occurrence ? 'font-style:italic;opacity:.75;' : ''}" ${e.earlier_occurrence ? `title="${t('md_tl_earlier')}"` : ''}>${_tlCas(e)}</span>
                    <span style="font-size:.85em; word-break:break-word;"><b>${_escape(e.actor || '')}</b> ${_escape((e.detail || '').slice(0, 140))}</span>
                </div>`).join('')
            : `<span style="font-size:.82em; font-style:italic;">${t('md_tl_no_events')}</span>`;
    } catch (e) {
        const tlEl = document.getElementById(`inline-tl-${kb64}`);
        if (tlEl) tlEl.innerHTML = `<span style="color:var(--error); font-size:.82em;">${t('md_tl_load_failed')}</span>`;
    }
}

// ── 390: Breadcrumb — cesta zpět u vnořených modalů ──────────────────────────
const _navStack = [];

function _navPushIssues() {
    if (!currentOpenChannel) return;
    const ch = currentOpenChannel;
    _navStack.push({label: `Issues (${ch.toUpperCase()})`, reopen: () => openIssuesModal(ch)});
    _navRender();
}

function _navBack() {
    const top = _navStack.pop();
    _navRender();
    if (top) top.reopen();
}

function _navClear() {
    _navStack.length = 0;
    _navRender();
}

function _navRender() {
    let chip = document.getElementById('modal-nav-chip');
    if (!_navStack.length) { if (chip) chip.remove(); return; }
    const top = _navStack[_navStack.length - 1];
    if (!chip) {
        chip = document.createElement('div');
        chip.id = 'modal-nav-chip';
        chip.style.cssText = 'position:fixed;bottom:14px;left:14px;z-index:10050;background:var(--panel);' +
            'border:1px solid var(--accent);border-radius:20px;padding:6px 14px;font-size:.82em;' +
            'box-shadow:0 4px 14px rgba(0,0,0,.4);display:flex;align-items:center;gap:8px;cursor:pointer;';
        document.body.appendChild(chip);
    }
    chip.innerHTML = `<span onclick="_navBack()" style="color:var(--accent);font-weight:600;">` +
        `<i class="fa-solid fa-arrow-left" style="margin-right:5px;"></i>${t('md_back_to', {label: _escape(top.label)})}</span>` +
        `<i class="fa-solid fa-times" onclick="event.stopPropagation();_navClear()" ` +
        `style="color:var(--text-muted);font-size:.85em;" title="${t('close')}"></i>`;
}

// 268: Alt+A → bulk acknowledge, Alt+E → CSV export
document.addEventListener('keydown', e => {
    if (e.altKey && e.key === 'a' && currentOpenChannel) { e.preventDefault(); bulkAcknowledge(); }
    if (e.altKey && e.key === 'e' && currentOpenChannel) { e.preventDefault(); bulkExportCsv(); }
});

// 223: Mobilní swipe na issue kartách (swipe right = acknowledge, swipe left = delete)
function _initSwipeGestures(container) {
    if (!container || window.innerWidth > 850) return;
    container.querySelectorAll('[data-issue-card]').forEach(card => {
        if (card.dataset.swipeInit) return;
        card.dataset.swipeInit = '1';
        let startX = 0, startY = 0, dx = 0;
        card.addEventListener('touchstart', e => {
            startX = e.touches[0].clientX;
            startY = e.touches[0].clientY;
            dx = 0;
        }, {passive: true});
        card.addEventListener('touchmove', e => {
            dx = e.touches[0].clientX - startX;
            const dy = Math.abs(e.touches[0].clientY - startY);
            if (Math.abs(dx) > dy && Math.abs(dx) > 10) {
                card.style.transform = `translateX(${dx * 0.5}px)`;
                card.style.opacity = String(1 - Math.min(Math.abs(dx) / 200, 0.4));
            }
        }, {passive: true});
        card.addEventListener('touchend', async () => {
            card.style.transform = '';
            card.style.opacity = '';
            const kb64 = card.dataset.issueKey;
            if (!kb64) return;
            if (dx > 80) {
                // Swipe right → acknowledge
                card.style.border = '1px solid var(--success)';
                await fetch(`/api/issues/${kb64}/acknowledge`, {method:'POST'});
                setTimeout(() => refreshModalIssuesContent(false), 400);
            } else if (dx < -80) {
                // Swipe left → delete (s potvrzením)
                if (confirm(t('md_confirm_delete_record'))) {
                    card.style.border = '1px solid var(--error)';
                    await fetch(`/api/issues/${kb64}/delete`, {method:'DELETE'});
                    setTimeout(() => refreshModalIssuesContent(false), 400);
                }
            }
        });
    });
}

// ---- Issue Assignee ----
async function _openAssignPicker(kb64) {
    document.querySelectorAll('.assign-picker').forEach(el => el.remove());
    let users = [];
    try { const r = await fetch('/api/users/list'); const d = await r.json(); users = d.users || []; } catch {}
    const menu = document.createElement('div');
    menu.className = 'assign-picker';
    menu.style.cssText = 'position:fixed;z-index:9999;background:var(--panel);border:1px solid var(--border);border-radius:6px;box-shadow:0 4px 16px rgba(0,0,0,.4);padding:4px 0;min-width:160px;';
    const opts = [{username: '', role: t('md_unassign')}].concat(users);
    opts.forEach(u => {
        const item = document.createElement('div');
        item.innerHTML = `<b style="font-size:.85em;">${_escape(u.username||t('md_remove'))}</b>${u.role&&u.username?` <span style="font-size:.72em;color:var(--text-muted);">${u.role}</span>`:''}`;
        item.style.cssText = 'padding:7px 14px;cursor:pointer;';
        item.onmouseenter = () => item.style.background = 'rgba(255,255,255,.07)';
        item.onmouseleave = () => item.style.background = '';
        item.onclick = async () => {
            menu.remove();
            await fetch(`/api/issues/${encodeURIComponent(kb64)}/assign`, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({username: u.username||null})});
            refreshModalIssuesContent && refreshModalIssuesContent(false);
        };
        menu.appendChild(item);
    });
    document.body.appendChild(menu);
    const trigger = document.activeElement;
    if (trigger) { const r = trigger.getBoundingClientRect(); menu.style.left=r.left+'px'; menu.style.top=(r.bottom+4)+'px'; }
    setTimeout(() => document.addEventListener('click', () => menu.remove(), {once:true}), 50);
}

// ---- AI Trend Report ----
async function openAiTrendReport() {
    const modal = document.getElementById('changelog-modal'); // Reuse changelog modal
    if (!modal) return;
    document.querySelector('#changelog-modal .modal-header span').innerHTML = '<i class="fa-solid fa-chart-line" style="color:var(--accent);"></i> AI Trend report';
    modal.style.display = 'flex';
    const body = document.getElementById('changelog-body');
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i><div style="margin-top:8px;">' + t('md_ai_analyzing_trends') + '</div></div>';
    try {
        const r = await fetch('/api/analyze/trend_report', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({days:7})});
        const d = await r.json();
        body.innerHTML = d.reply || `<div style="color:var(--error);">${d.error||t('md_error')}</div>`;
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_network_error_detail', {msg: e})}</div>`; }
}

// ---- Triage View ----
async function openTriageView() {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    body.insertAdjacentHTML('afterbegin', '<div id="triage-panel" style="background:rgba(253,126,20,.06);border:1px solid rgba(253,126,20,.3);border-radius:6px;padding:12px;margin-bottom:10px;"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_loading_triage') + '</div>');
    try {
        const r = await fetch('/api/issues/triage');
        const d = await r.json();
        const issues = d.issues || [];
        const el = document.getElementById('triage-panel');
        if (!el) return;
        const sevColors = {critical:'#ff4500', high:'#fd7e14', medium:'#ffc107', low:'#6c757d'};
        el.innerHTML = `<div style="font-size:.72em;text-transform:uppercase;color:rgba(253,126,20,.8);margin-bottom:10px;letter-spacing:.07em;"><i class="fa-solid fa-fire"></i> ${t('md_triage_header', {n: issues.length})}</div>` +
            issues.slice(0, 20).map((iss, idx) => {
                const sc = sevColors[iss.severity] || 'var(--accent)';
                const score = iss.urgency_score || 0;
                return `<div style="display:flex;align-items:center;gap:10px;padding:5px 8px;margin-bottom:3px;background:var(--panel);border-radius:4px;border-left:3px solid ${sc};font-size:.82em;">
                    <span style="min-width:20px;text-align:right;font-weight:700;color:${score>6?'var(--error)':score>3?'#fd7e14':'var(--text-muted)'};">${score}</span>
                    <span style="min-width:60px;color:var(--text-muted);font-size:.75em;">${_escape((iss.channel_type||'?').toUpperCase())}</span>
                    <b style="min-width:80px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape(iss.host||'?')}</b>
                    <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-muted);">${_escape((iss.last_line||'').slice(0,80))}</span>
                </div>`;
            }).join('');
    } catch(e) {
        const el = document.getElementById('triage-panel');
        if (el) el.innerHTML = `<span style="color:var(--error);">${t('md_error_detail', {msg: e})}</span>`;
    }
}

// ---- Issue Acknowledge ----
async function _ackIssue(kb64) {
    await fetch(`/api/issues/${encodeURIComponent(kb64)}/acknowledge`, {method:'POST'});
    refreshModalIssuesContent && refreshModalIssuesContent(false);
}
async function _unackIssue(kb64) {
    await fetch(`/api/issues/${encodeURIComponent(kb64)}/unacknowledge`, {method:'POST'});
    refreshModalIssuesContent && refreshModalIssuesContent(false);
}

// ---- Issue Timeline ----
async function openIssueTimeline(kb64) {
    document.getElementById('comments-modal').style.display = 'flex';
    _commentsKey = kb64;
    if (currentOpenChannel) _pushBreadcrumb('comments-modal', 'Issues', () => openIssuesModal(currentOpenChannel));
    try {
        const raw = atob(kb64);
        document.getElementById('comments-issue-key').textContent = raw;
    } catch {}
    const thread = document.getElementById('comments-thread');
    thread.innerHTML = `<div style="text-align:center;padding:16px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch(`/api/issues/${encodeURIComponent(kb64)}/timeline`);
        const d = await r.json();
        const events = d.timeline || [];
        if (!events.length) { thread.innerHTML = `<div style="text-align:center;padding:20px;color:var(--text-muted);">${t('md_no_events')}</div>`; return; }
        const icons = {comment:'fa-comment', auto_remediation:'fa-robot', action:'fa-bolt', acknowledged:'fa-check-double', tag:'fa-tag'};
        const colors = {comment:'var(--accent)', auto_remediation:'#a855f7', action:'#0078d4', acknowledged:'#f0ad4e', tag:'#6c757d'};
        thread.innerHTML = `<div style="position:relative;padding-left:20px;border-left:2px solid var(--border);margin-left:8px;">` +
            events.map(ev => {
                const ic = icons[ev.type] || 'fa-circle';
                const cl = colors[ev.type] || 'var(--text-muted)';
                const ts = fmtTs((ev.at||''));
                return `<div style="margin-bottom:14px;position:relative;">
                    <div style="position:absolute;left:-26px;top:2px;width:12px;height:12px;border-radius:50%;background:${cl};border:2px solid var(--bg);"></div>
                    <div style="font-size:.75em;color:var(--text-muted);">${ts} · <b>${_escape(ev.actor||'?')}</b></div>
                    <div style="font-size:.85em;margin-top:2px;"><i class="fa-solid ${ic}" style="color:${cl};margin-right:5px;"></i>${_escape(ev.detail||'')}</div>
                </div>`;
            }).join('') + `</div>`;
    } catch { thread.innerHTML = `<div style="color:var(--error);padding:12px;">${t('load_error')}</div>`; }
}

// ---- Dashboard Widget Layout ----
const _DASH_WIDGETS = ['Hardware', 'Network', 'Security & Agents', 'AI Engine', 'Database & Runtime', 'Detektory'];
const _DASH_LS_KEY = 'sentinel_dash_hidden';

function _dashGetHidden() {
    try { return JSON.parse(localStorage.getItem(_DASH_LS_KEY) || '[]'); } catch { return []; }
}
function _dashSetHidden(list) {
    localStorage.setItem(_DASH_LS_KEY, JSON.stringify(list));
}
function _dashApply() {
    const hidden = _dashGetHidden();
    document.querySelectorAll('.sys-section').forEach(sec => {
        const title = sec.querySelector('.sys-section-title')?.textContent?.trim() || '';
        const match = _DASH_WIDGETS.find(w => title.includes(w));
        if (match) sec.style.display = hidden.includes(match) ? 'none' : '';
    });
}
function _dashToggle(widget) {
    const hidden = _dashGetHidden();
    const idx = hidden.indexOf(widget);
    if (idx >= 0) hidden.splice(idx, 1); else hidden.push(widget);
    _dashSetHidden(hidden);
    _dashApply();
}
function openDashLayout() {
    const hidden = _dashGetHidden();
    let menu = document.getElementById('dash-layout-menu');
    if (menu) { menu.remove(); return; }
    menu = document.createElement('div');
    menu.id = 'dash-layout-menu';
    menu.style.cssText = 'position:fixed;z-index:9999;background:var(--panel);border:1px solid var(--border);border-radius:8px;box-shadow:0 4px 16px rgba(0,0,0,.4);padding:8px 0;min-width:200px;top:50%;left:50%;transform:translate(-50%,-50%);';
    menu.innerHTML = `<div style="padding:6px 14px 10px;font-size:.78em;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);border-bottom:1px solid var(--border);margin-bottom:4px;">${t('md_dash_visible_sections')}</div>` +
        _DASH_WIDGETS.map(w => `<div onclick="_dashToggle('${w}')" style="padding:7px 14px;cursor:pointer;display:flex;align-items:center;gap:8px;font-size:.85em;"
            onmouseenter="this.style.background='rgba(255,255,255,.06)'" onmouseleave="this.style.background=''">
            <i class="fa-solid fa-${hidden.includes(w)?'eye-slash':'eye'}" style="color:${hidden.includes(w)?'var(--text-muted)':'var(--success)'};min-width:14px;"></i>
            ${w}
        </div>`).join('') +
        `<div style="border-top:1px solid var(--border);margin-top:4px;padding:6px 14px;"><button onclick="document.getElementById('dash-layout-menu').remove()" style="width:100%;padding:4px;background:transparent;border:1px solid var(--border);border-radius:4px;cursor:pointer;font-size:.82em;">${t('close')}</button></div>`;
    document.body.appendChild(menu);
    setTimeout(() => document.addEventListener('click', e => { if (!menu.contains(e.target)) menu.remove(); }, {once:true}), 100);
}
// Auto-apply on sys monitor load (defer-safe)
(function() {
    function _initSysMonObs() {
        const obs = new MutationObserver(() => _dashApply());
        const target = document.getElementById('sys-monitor-content');
        if (target) obs.observe(target, {childList:true, subtree:true});
    }
    if (document.readyState !== 'loading') _initSysMonObs();
    else document.addEventListener('DOMContentLoaded', _initSysMonObs);
})();

// ---- Health History ----
let _healthChart = null;
async function openHealthHistory() {
    document.getElementById('health-history-modal').style.display = 'flex';
    await loadHealthHistory(7);
}
async function loadHealthHistory(days) {
    try {
        const r = await fetch(`/api/health/history?days=${days}`);
        const d = await r.json();
        const hist = d.history || [];
        const labels = hist.map(h => h.ts.slice(5,16).replace('T',' '));
        const scores = hist.map(h => h.score);
        const issues = hist.map(h => h.issues);
        if (_healthChart) { _healthChart.destroy(); _healthChart = null; }
        const ctx = document.getElementById('health-chart');
        if (!ctx || !window.Chart) return;
        _healthChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels,
                datasets: [
                    {label: 'Health Score', data: scores, borderColor: 'var(--success)', borderWidth: 2, pointRadius: 0, fill: false, yAxisID: 'y'},
                    {label: 'Issues', data: issues, borderColor: 'var(--error)', borderWidth: 1.5, pointRadius: 0, fill: true, backgroundColor: 'rgba(220,53,69,.08)', yAxisID: 'y2'}
                ]
            },
            options: {
                animation: false, responsive: true,
                plugins: {legend: {display: true, labels: {font: {size: 11}}}},
                scales: {
                    x: {ticks: {maxTicksLimit: 10, font: {size: 9}}},
                    y: {min: 0, max: 100, position: 'left', title: {display: true, text: 'Score', font: {size: 9}}},
                    y2: {min: 0, position: 'right', grid: {drawOnChartArea: false}, title: {display: true, text: 'Issues', font: {size: 9}}}
                }
            }
        });
        if (hist.length) {
            const avg = Math.round(scores.reduce((a,b)=>a+b,0)/scores.length);
            const min = Math.min(...scores), max = Math.max(...scores);
            document.getElementById('health-stats').innerHTML =
                `<span>${t('md_avg')}: <b>${avg}</b></span><span>Min: <b style="color:var(--error);">${min}</b></span><span>Max: <b style="color:var(--success);">${max}</b></span><span>${t('graph_samples')}: <b>${hist.length}</b></span>`;
        }
    } catch(e) { console.error('health history', e); }
}

// ---- SSH Execute Modal ----
function openSshModal(host) {
    const modal = document.getElementById('ssh-modal');
    if (!modal) return;
    document.getElementById('ssh-modal-host').textContent = host || '';
    document.getElementById('ssh-host-input').value = host || '';
    document.getElementById('ssh-cmd-input').value = '';
    document.getElementById('ssh-output').style.display = 'none';
    document.getElementById('ssh-output').textContent = '';
    modal.style.display = 'flex';
    setTimeout(() => document.getElementById('ssh-cmd-input').focus(), 100);
    // Načti allowed commands
    _sshLoadAllowedCmds();
}

async function _sshLoadAllowedCmds() {
    const el = document.getElementById('ssh-allowed-cmds');
    if (!el) return;
    try {
        const r = await fetch('/api/v1/allowed-commands');
        const d = await r.json();
        const rules = d.rules || [];
        if (!rules.length) {
            el.innerHTML = `<span style="color:var(--text-muted);">${t('md_ssh_no_allowed')}</span>`;
            return;
        }
        el.innerHTML = `<span style="color:var(--text-muted);display:block;margin-bottom:4px;">${t('md_ssh_allowed_hint')}</span>` +
            rules.map(r => `<span onclick="document.getElementById('ssh-cmd-input').value='${r.pattern.replace(/'/g,"\\'")}';"
                style="display:inline-block;background:rgba(0,120,212,.15);color:var(--accent);border:1px solid rgba(0,120,212,.3);border-radius:4px;
                       padding:2px 8px;margin:2px;cursor:pointer;font-family:monospace;font-size:.8em;"
                title="${r.description || r.pattern}">${_escape(r.pattern)}</span>`
            ).join('');
    } catch(e) {
        el.innerHTML = `<span style="color:var(--text-muted);">${t('md_ssh_allowlist_error')}</span>`;
    }
}
function closeSshModal() { document.getElementById('ssh-modal').style.display = 'none'; }
async function runSshModal() {
    const host = document.getElementById('ssh-host-input').value.trim();
    const cmd = document.getElementById('ssh-cmd-input').value.trim();
    const out = document.getElementById('ssh-output');
    const btn = document.getElementById('ssh-run-btn');
    if (!host || !cmd) { out.style.display='block'; out.textContent=t('md_ssh_enter_host_cmd'); return; }
    btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    out.style.display = 'block';
    out.textContent = `▶ ${host}: ${cmd}\n${'─'.repeat(40)}\n`;
    // SSE streaming (046) — výstup přichází průběžně
    try {
        const resp = await fetch('/api/ssh/stream', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({host, command: cmd})
        });
        if (!resp.ok) {
            const d = await resp.json().catch(() => ({}));
            out.textContent += `✗ ${t('md_error_caps', {msg: d.error || resp.status})}`;
            return;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
            const {done, value} = await reader.read();
            if (done) break;
            buf += decoder.decode(value, {stream: true});
            const lines = buf.split('\n');
            buf = lines.pop();
            for (const line of lines) {
                if (!line.startsWith('data:')) continue;
                try {
                    const ev = JSON.parse(line.slice(5).trim());
                    if (ev.line !== undefined) out.textContent += ev.line + '\n';
                    if (ev.done) {
                        out.textContent += ev.rc === 0 ? '─'.repeat(40) + '\n✓ Exit 0\n'
                                                       : '─'.repeat(40) + `\n✗ Exit ${ev.rc}\n`;
                    }
                    out.scrollTop = out.scrollHeight;
                } catch(_) {}
            }
        }
    } catch(e) { out.textContent += t('md_network_error_detail', {msg: e}); }
    finally { btn.disabled=false; btn.innerHTML='<i class="fa-solid fa-play"></i> ' + t('ssh_run'); }
}

// ---- Topology Map ----
async function openTopology() {
    const modal = document.getElementById('topology-modal');
    const body = document.getElementById('topology-body');
    modal.style.display = 'flex';
    body.innerHTML = '<div style="text-align:center;padding:30px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>';
    try {
        const r = await fetch('/api/agents/health');
        const d = await r.json();
        const agents = d.agents || [];
        // Group by agent_group
        const groups = {};
        agents.forEach(a => { const g = a.agent_group || t('md_no_group'); if (!groups[g]) groups[g] = []; groups[g].push(a); });
        const statusColor = a => {
            if (a.maintenance_until && new Date(a.maintenance_until) > new Date()) return '#fa8231';
            return a.status === 'ONLINE' ? 'var(--success)' : 'var(--error)';
        };
        body.innerHTML = Object.entries(groups).map(([grp, ags]) => {
            const cards = ags.map(a => {
                const sc = statusColor(a);
                const lag = a.last_data_lag_ms != null ? `<div style="font-size:.65em;color:var(--text-muted);">${Math.round(a.last_data_lag_ms/1000)}s lag</div>` : '';
                return `<div onclick="document.getElementById('topology-modal').style.display='none'; openAgentDetailModal('${_escape(a.hostname)}')"
                    style="cursor:pointer;padding:10px 12px;background:var(--panel);border:1px solid var(--border);border-left:3px solid ${sc};border-radius:6px;min-width:140px;transition:transform .15s;"
                    onmouseenter="this.style.transform='translateY(-2px)'" onmouseleave="this.style.transform=''">
                    <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px;">
                        <div style="width:8px;height:8px;border-radius:50%;background:${sc};${a.status==='ONLINE'?'box-shadow:0 0 5px '+sc:''}"></div>
                        <b style="font-size:.85em;">${_escape(a.hostname)}</b>
                    </div>
                    <div style="font-size:.7em;color:var(--text-muted);">${a.alerts_24h > 0 ? '<span style="color:var(--error);">' + t('md_alerts_24h', {n: a.alerts_24h}) + '</span>' : '✓ OK'}</div>
                    ${lag}
                    ${a.agent_version ? `<div style="font-size:.62em;color:var(--text-muted);font-family:monospace;">${_escape(a.agent_version.slice(0,8))}</div>` : ''}
                </div>`;
            }).join('');
            return `<div style="margin-bottom:20px;">
                <div style="font-size:.75em;text-transform:uppercase;letter-spacing:.07em;color:var(--accent);margin-bottom:10px;display:flex;align-items:center;gap:8px;">
                    <i class="fa-solid fa-layer-group"></i> ${_escape(grp)} <span style="color:var(--text-muted);font-weight:400;">(${ags.length})</span>
                </div>
                <div style="display:flex;flex-wrap:wrap;gap:10px;">${cards}</div>
            </div>`;
        }).join('');
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_error_detail', {msg: e})}</div>`; }
}

// ---- Changelog ----
async function openChangelog() {
    const modal = document.getElementById('changelog-modal');
    const body = document.getElementById('changelog-body');
    modal.style.display = 'flex';
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/changelog?limit=40');
        const d = await r.json();
        const commits = d.commits || [];
        if (!commits.length) { body.innerHTML = `<div style="color:var(--text-muted);padding:20px;text-align:center;">${t('md_no_git_history')}</div>`; return; }
        const typeIcon = s => {
            if (s.startsWith('feat')) return {ic:'fa-star', cl:'#a855f7'};
            if (s.startsWith('fix')) return {ic:'fa-bug', cl:'var(--error)'};
            if (s.startsWith('chore')) return {ic:'fa-wrench', cl:'var(--text-muted)'};
            if (s.startsWith('docs')) return {ic:'fa-book', cl:'#0078d4'};
            return {ic:'fa-circle', cl:'var(--text-muted)'};
        };
        body.innerHTML = commits.map(c => {
            const {ic, cl} = typeIcon(c.subject);
            return `<div style="display:flex;gap:10px;padding:8px 4px;border-bottom:1px solid var(--border);align-items:flex-start;">
                <i class="fa-solid ${ic}" style="color:${cl};margin-top:3px;min-width:14px;"></i>
                <div style="flex:1;min-width:0;">
                    <div style="font-size:.88em;">${_escape(c.subject)}</div>
                    <div style="font-size:.72em;color:var(--text-muted);">${_escape(c.when)} · <code style="color:var(--accent);">${c.short}</code></div>
                </div>
            </div>`;
        }).join('');
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_error_detail', {msg: e})}</div>`; }
}

// ---- Pattern Editor ----
async function openPatternEditor() {
    document.getElementById('pattern-modal').style.display = 'flex';
    await _loadPatterns();
}
async function _loadPatterns() {
    const list = document.getElementById('pattern-list');
    list.innerHTML = `<div style="color:var(--text-muted);font-size:.82em;">${t('loading')}</div>`;
    try {
        const r = await fetch('/api/patterns');
        const d = await r.json();
        const pats = d.patterns || [];
        if (!pats.length) { list.innerHTML = `<div style="color:var(--text-muted);font-size:.82em;">${t('md_no_custom_patterns')}</div>`; return; }
        list.innerHTML = pats.map(p => `<div style="display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--border);font-size:.82em;">
            <span style="min-width:10px;color:${p.enabled?'var(--success)':'var(--text-muted)'};" title="${p.enabled?t('md_active'):t('md_disabled')}">●</span>
            <b style="min-width:100px;">${_escape(p.name)}</b>
            <code style="flex:1;font-size:.8em;color:var(--accent);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape(p.pattern)}</code>
            <span style="color:var(--text-muted);min-width:60px;">${_escape(p.channel)}</span>
            <i class="fa-solid fa-toggle-${p.enabled?'on':'off'}" style="cursor:pointer;color:var(--accent);" onclick="_togglePattern(${p.id})"></i>
            <i class="fa-solid fa-trash" style="cursor:pointer;color:var(--error);" onclick="_deletePattern(${p.id})"></i>
        </div>`).join('');
    } catch { list.innerHTML = `<div style="color:var(--error);">${t('md_error')}</div>`; }
}
async function _addPattern() {
    const name = document.getElementById('pat-name').value.trim();
    const plugin = document.getElementById('pat-plugin').value.trim();
    const pattern = document.getElementById('pat-pattern').value.trim();
    const channel = document.getElementById('pat-channel').value;
    const msg = document.getElementById('pat-msg');
    if (!name||!plugin||!pattern) { msg.textContent = t('md_fill_all_fields'); return; }
    const r = await fetch('/api/patterns', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name,plugin,pattern,channel})});
    const d = await r.json();
    if (d.status==='ok') { msg.textContent=''; ['pat-name','pat-plugin','pat-pattern'].forEach(id=>document.getElementById(id).value=''); await _loadPatterns(); }
    else msg.textContent = d.status || d.error || t('md_error');
}
async function _togglePattern(id) { await fetch(`/api/patterns/${id}/toggle`, {method:'POST'}); await _loadPatterns(); }
async function _deletePattern(id) { if (!confirm(t('md_confirm_delete_pattern'))) return; await fetch(`/api/patterns/${id}`, {method:'DELETE'}); await _loadPatterns(); }
async function _testPattern() {
    const pat = document.getElementById('pat-pattern').value || document.getElementById('pat-test-text').dataset.lastPat || '';
    const text = document.getElementById('pat-test-text').value;
    const res = document.getElementById('pat-test-result');
    if (!pat||!text) { res.textContent=t('md_enter_pattern_text'); return; }
    const r = await fetch('/api/patterns/test', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({pattern:pat,text})});
    const d = await r.json();
    if (d.error) res.innerHTML = `<span style="color:var(--error);">${t('md_invalid_regex', {msg: _escape(d.error)})}</span>`;
    else if (d.match) res.innerHTML = `<span style="color:var(--success);">✓ MATCH${d.groups.length?' — ' + t('md_groups_lc') + ': '+d.groups.map(g=>`<code>${_escape(g)}</code>`).join(', '):''}</span>`;
    else res.innerHTML = `<span style="color:var(--text-muted);">${t('md_no_match')}</span>`;
}

// ---- System Errors Modal ----
async function openSystemErrorsModal() {
    const modal = document.getElementById('system-errors-modal');
    const body = document.getElementById('system-errors-body');
    modal.style.display = 'flex';
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/system/errors?limit=100');
        const d = await r.json();
        const errs = d.errors || [];
        if (!errs.length) { body.innerHTML = '<div style="color:var(--success);text-align:center;padding:20px;"><i class="fa-solid fa-check-circle"></i> ' + t('sys_errors_none') + '</div>'; return; }
        const lvlColor = {ERROR:'var(--error)', CRITICAL:'#ff4500', WARNING:'var(--warning)'};
        body.innerHTML = errs.map(e => {
            const cl = lvlColor[e.level] || 'var(--text-muted)';
            return `<div style="margin-bottom:8px;padding:8px 10px;border:1px solid var(--border);border-left:3px solid ${cl};border-radius:4px;background:var(--panel);">
                <div style="font-size:.75em;color:var(--text-muted);">${fmtTs((e.timestamp||''))} · <span style="color:${cl};font-weight:700;">${e.level}</span> · ${_escape(e.source||'')}</div>
                <div style="margin-top:3px;font-size:.82em;">${_escape(e.message||'')}</div>
            </div>`;
        }).join('');
    } catch { body.innerHTML = `<div style="color:var(--error);">${t('load_error')}</div>`; }
}
function closeSystemErrorsModal() { document.getElementById('system-errors-modal').style.display = 'none'; }

// ---- Comment Templates ----
let _templatesPanelOpen = false;

async function _loadCommentTemplates() {
    try {
        const r = await fetch('/api/comments/templates');
        const d = await r.json();
        return d.templates || [];
    } catch { return []; }
}

async function _showTemplatesPicker() {
    const tpls = await _loadCommentTemplates();
    const inp = document.getElementById('comments-input');
    if (!inp) return;
    // Odstraň existující picker
    document.querySelectorAll('.tpl-picker').forEach(el => el.remove());
    if (!tpls.length) { _uiAlert(t('md_no_templates_hint')); return; }
    const menu = document.createElement('div');
    menu.className = 'tpl-picker';
    menu.style.cssText = 'position:fixed;z-index:9999;background:var(--panel);border:1px solid var(--border);border-radius:6px;box-shadow:0 4px 16px rgba(0,0,0,.4);padding:4px 0;min-width:220px;max-height:240px;overflow-y:auto;';
    tpls.forEach(t => {
        const item = document.createElement('div');
        item.innerHTML = `<b style="font-size:.85em;">${_escape(t.name)}</b><div style="font-size:.75em;color:var(--text-muted);margin-top:2px;">${_escape(t.text.slice(0,60))}${t.text.length>60?'…':''}</div>`;
        item.style.cssText = 'padding:8px 14px;cursor:pointer;';
        item.onmouseenter = () => item.style.background = 'rgba(255,255,255,0.07)';
        item.onmouseleave = () => item.style.background = '';
        item.onclick = () => { inp.value = t.text; inp.focus(); menu.remove(); };
        menu.appendChild(item);
    });
    document.body.appendChild(menu);
    const r = inp.getBoundingClientRect();
    menu.style.left = r.left + 'px';
    menu.style.top = (r.top - menu.offsetHeight - 4) + 'px';
    setTimeout(() => document.addEventListener('click', () => menu.remove(), {once: true}), 50);
}

// ---- Host Heatmap ----
async function openHostHeatmap() {
    document.getElementById('host-heatmap-modal').style.display = 'flex';
    await loadHostHeatmap(7);
}
async function loadHostHeatmap(days) {
    const body = document.getElementById('host-heatmap-body');
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch(`/api/alerts/host_heatmap?days=${days}`);
        const d = await r.json();
        const data = d.data || [];
        if (!data.length) { body.innerHTML = `<div style="color:var(--text-muted);text-align:center;padding:20px;">${t('no_data')}</div>`; return; }
        // Pivot: hosts × days
        const hosts = [...new Set(data.map(x=>x.host))].sort();
        const days_set = [...new Set(data.map(x=>x.day))].sort();
        const lookup = {};
        data.forEach(x => { lookup[`${x.host}|${x.day}`] = x.count; });
        const maxVal = Math.max(...data.map(x=>x.count), 1);
        const heatColor = (cnt) => {
            if (!cnt) return 'rgba(255,255,255,0.03)';
            const ratio = Math.min(cnt / maxVal, 1);
            const r = Math.round(40 + ratio * 180), g = Math.round(180 - ratio * 150), b = 40;
            return `rgb(${r},${g},${b})`;
        };
        let html = `<table style="border-collapse:collapse;font-size:.75em;width:100%;">
            <tr><th style="padding:4px 8px;color:var(--text-muted);text-align:left;">Host</th>
            ${days_set.map(d=>`<th style="padding:4px 3px;color:var(--text-muted);text-align:center;min-width:32px;">${d.slice(5)}</th>`).join('')}
            <th style="padding:4px 8px;color:var(--text-muted);">Σ</th></tr>`;
        hosts.forEach(h => {
            const total = days_set.reduce((s,d)=>s+(lookup[`${h}|${d}`]||0),0);
            html += `<tr><td style="padding:4px 8px;white-space:nowrap;">${_escape(h)}</td>
                ${days_set.map(day=>{const cnt=lookup[`${h}|${day}`]||0;return `<td title="${t('md_heat_cell', {n: cnt, day})}" style="padding:3px;text-align:center;"><div style="width:28px;height:22px;background:${heatColor(cnt)};border-radius:3px;margin:0 auto;display:flex;align-items:center;justify-content:center;font-size:.8em;color:${cnt>maxVal*.5?'#fff':'var(--text-muted)'};">${cnt||''}</div></td>`;}).join('')}
                <td style="padding:4px 8px;font-weight:700;color:${total>0?'var(--error)':'var(--text-muted)'};">${total}</td></tr>`;
        });
        html += '</table>';
        body.innerHTML = html;
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_error_detail', {msg: e})}</div>`; }
}

// ---- Plugin Dependency Graph ----
async function openPluginGraph() {
    const modal = document.getElementById('plugin-graph-modal');
    const body = document.getElementById('plugin-graph-body');
    modal.style.display = 'flex';
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/plugins/graph');
        const d = await r.json();
        const nodes = d.nodes || [], edges = d.edges || [];
        const logs = nodes.filter(n=>n.type==='log');
        const plugins = nodes.filter(n=>n.type==='plugin');
        const channels = nodes.filter(n=>n.type==='channel');
        const typeColor = {log:'rgba(0,120,212,.15)', plugin:'rgba(168,85,247,.15)', channel:'rgba(220,53,69,.12)'};
        const typeBorder = {log:'rgba(0,120,212,.4)', plugin:'rgba(168,85,247,.4)', channel:'rgba(220,53,69,.35)'};
        const typeLbl = {log:'Log', plugin:'Plugin', channel:t('channel')};
        const col = (type) => `background:${typeColor[type]||'rgba(255,255,255,.05)'};border:1px solid ${typeBorder[type]||'var(--border)'};`;
        const nodeHtml = (n) => `<div style="${col(n.type)} border-radius:6px;padding:4px 10px;font-size:.8em;display:inline-block;margin:3px;white-space:nowrap;" title="${n.type}">
            <span style="font-size:.7em;color:var(--text-muted);">${typeLbl[n.type]||n.type}</span><br>${_escape(n.label||n.id.replace('log:','').replace('channel:',''))}
        </div>`;
        let html = `<div style="display:grid;grid-template-columns:1fr auto 1fr auto 1fr;gap:10px;align-items:start;">
            <div><div style="font-size:.72em;text-transform:uppercase;color:var(--text-muted);margin-bottom:8px;">${t('md_log_files')}</div>${logs.map(nodeHtml).join('')}</div>
            <div style="display:flex;flex-direction:column;justify-content:center;height:100%;padding-top:30px;color:var(--text-muted);font-size:1.2em;">→</div>
            <div><div style="font-size:.72em;text-transform:uppercase;color:var(--text-muted);margin-bottom:8px;">${t('md_plugins')}</div>${plugins.map(nodeHtml).join('')}</div>
            <div style="display:flex;flex-direction:column;justify-content:center;height:100%;padding-top:30px;color:var(--text-muted);font-size:1.2em;">→</div>
            <div><div style="font-size:.72em;text-transform:uppercase;color:var(--text-muted);margin-bottom:8px;">${t('int_channel_names')}</div>${channels.map(nodeHtml).join('')}</div>
        </div>
        <div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--border);">
            <div style="font-size:.72em;text-transform:uppercase;color:var(--text-muted);margin-bottom:8px;">${t('md_edges_overview', {n: edges.length})}</div>
            <div style="font-size:.8em;display:flex;flex-wrap:wrap;gap:6px;">
                ${edges.map(e=>`<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:4px;padding:2px 8px;">${_escape(e.from)} → ${_escape(e.to)}</span>`).join('')}
            </div>
        </div>`;
        body.innerHTML = html;
    } catch(e) { body.innerHTML = `<div style="color:var(--error);">${t('md_error_detail', {msg: e})}</div>`; }
}

// ---- Config Diff ----
async function openConfigDiff() {
    const modal = document.getElementById('config-diff-modal');
    const body = document.getElementById('config-diff-body');
    modal.style.display = 'flex';
    body.textContent = t('loading');
    try {
        const r = await fetch('/api/config/diff');
        const d = await r.json();
        if (d.error) { body.textContent = t('md_error_detail', {msg: d.error}); return; }
        if (!d.has_diff) { body.innerHTML = '<div style="color:var(--success);text-align:center;padding:20px;font-family:sans-serif;"><i class="fa-solid fa-check-circle"></i> ' + t('md_config_no_diff') + '</div>'; return; }
        // Barevný diff
        const lines = (d.diff||'').split('\n');
        body.innerHTML = lines.map(l => {
            let color = 'var(--text-main)';
            if (l.startsWith('+')) color = '#4caf50';
            else if (l.startsWith('-')) color = '#f44336';
            else if (l.startsWith('@@')) color = '#2196f3';
            return `<span style="color:${color};display:block;">${_escape(l)}</span>`;
        }).join('');
    } catch(e) { body.textContent = t('md_error_detail', {msg: e}); }
}

// ---- Plugin Hot-reload ----
async function reloadPlugins() {
    const btn = document.activeElement;
    if (btn) btn.disabled = true;
    try {
        const r = await fetch('/api/plugins/reload', {method:'POST'});
        const d = await r.json();
        if (d.status === 'ok') _uiAlert(`${t('md_plugins_reloaded', {n: d.count})}\n${(d.loaded||[]).map(p=>p.name).join(', ')}`);
        else _uiAlert(t('md_error_detail', {msg: d.message||'?'}));
    } catch (e) { _uiAlert(t('md_network_error_detail', {msg: e})); }
    finally { if (btn) btn.disabled = false; }
}

// ---- Issue Severity Picker ----
const _SEV_OPTS = [
    {v:'critical', label:'🔴 CRITICAL', color:'#ff4500'},
    {v:'high',     label:'🟠 HIGH',     color:'#fd7e14'},
    {v:'medium',   label:'🟡 MEDIUM',   color:'#ffc107'},
    {v:'low',      label:'⚪ LOW',      color:'#6c757d'},
    {v:'',         labelKey:'cancel', color:'var(--text-muted)'},
];

function _setSeverity(kb64, triggerEl) {
    // Popup mini-menu pod triggerem
    document.querySelectorAll('.sev-picker').forEach(el => el.remove());
    const menu = document.createElement('div');
    menu.className = 'sev-picker';
    menu.style.cssText = 'position:fixed; z-index:9999; background:var(--panel); border:1px solid var(--border); border-radius:6px; box-shadow:0 4px 16px rgba(0,0,0,.4); padding:4px 0; min-width:140px;';
    _SEV_OPTS.forEach(opt => {
        const item = document.createElement('div');
        item.textContent = opt.labelKey ? '— ' + t(opt.labelKey) : opt.label;
        item.style.cssText = `padding:7px 14px; cursor:pointer; font-size:0.85em; color:${opt.color};`;
        item.onmouseenter = () => item.style.background = 'rgba(255,255,255,0.07)';
        item.onmouseleave = () => item.style.background = '';
        item.onclick = async () => {
            menu.remove();
            await fetch(`/api/issues/${encodeURIComponent(kb64)}/severity`, {
                method: 'POST', headers: {'Content-Type':'application/json'},
                body: JSON.stringify({severity: opt.v})
            });
            refreshModalIssuesContent && refreshModalIssuesContent(false);
        };
        menu.appendChild(item);
    });
    document.body.appendChild(menu);
    const r = triggerEl.getBoundingClientRect();
    menu.style.left = r.left + 'px';
    menu.style.top = (r.bottom + 4) + 'px';
    setTimeout(() => document.addEventListener('click', () => menu.remove(), {once: true}), 50);
}

// ---- Issue Tags ----
let _tagModalKey = null;

async function _openTagModal(kb64) {
    _tagModalKey = kb64;
    document.getElementById('tag-modal').style.display = 'flex';
    if (currentOpenChannel) _pushBreadcrumb('tag-modal', 'Issues', () => openIssuesModal(currentOpenChannel));
    document.getElementById('tag-input').value = '';
    document.getElementById('tag-msg').textContent = '';
    await _loadTagModal(kb64);
}

function closeTagModal() {
    document.getElementById('tag-modal').style.display = 'none';
    _tagModalKey = null;
    _clearBreadcrumb('tag-modal');
}

async function _loadTagModal(kb64) {
    const list = document.getElementById('tag-list');
    list.innerHTML = `<span style="color:var(--text-muted); font-size:0.85em;">${t('loading')}</span>`;
    try {
        const r = await fetch(`/api/issues/${encodeURIComponent(kb64)}/tags`);
        const d = await r.json();
        const tags = d.tags || [];
        if (!tags.length) {
            list.innerHTML = `<span style="color:var(--text-muted); font-size:0.82em;">${t('tag_no_tags')}</span>`;
            return;
        }
        list.innerHTML = tags.map(t =>
            `<span style="background:rgba(0,120,212,0.2); color:#a3cfff; border:1px solid rgba(0,120,212,0.3); border-radius:10px; font-size:0.82em; padding:2px 9px; display:inline-flex; align-items:center; gap:5px;">
                #${_escape(t.tag)}
                <i class="fa-solid fa-xmark" style="cursor:pointer; font-size:0.75em;" onclick="deleteTag(${t.id}, '${kb64}')"></i>
            </span>`
        ).join('');
    } catch {
        list.innerHTML = `<span style="color:var(--error); font-size:0.82em;">${t('load_error')}</span>`;
    }
}

async function addTagFromModal() {
    if (!_tagModalKey) return;
    const inp = document.getElementById('tag-input');
    const msg = document.getElementById('tag-msg');
    const tag = inp.value.trim();
    if (!tag) { msg.textContent = t('md_tag_empty'); return; }
    msg.textContent = '';
    try {
        const r = await fetch(`/api/issues/${encodeURIComponent(_tagModalKey)}/tags`, {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({tag})
        });
        if (r.ok) { inp.value = ''; await _loadTagModal(_tagModalKey); refreshModalIssuesContent(false); }
        else msg.textContent = t('md_tag_add_error');
    } catch { msg.textContent = t('settings_network_error'); }
}

async function deleteTag(id, kb64) {
    try {
        await fetch(`/api/issues/tags/${id}`, {method: 'DELETE'});
        await _loadTagModal(kb64);
        refreshModalIssuesContent(false);
    } catch {}
}

function _filterByTag(tag) {
    const inp = document.getElementById('issues-filter-input');
    if (inp) { inp.value = '#' + tag; filterIssueCards('#' + tag); }
}

// ---- Batch AI Analysis ----
async function _batchAiAnalyze() {
    const btn = document.getElementById('batch-ai-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('batch_ai_analyzing'); }
    const body = document.getElementById('dedicated-modal-body');
    const placeholder = document.createElement('div');
    placeholder.id = 'batch-ai-result';
    placeholder.style.cssText = 'background:rgba(168,85,247,.08);border:1px solid rgba(168,85,247,.3);border-radius:6px;padding:12px;margin-bottom:10px;font-size:.85em;';
    placeholder.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_ai_analyzing');
    if (body) body.insertAdjacentElement('afterbegin', placeholder);

    const chLabel = {'infra':t('mynotify_cat_infra'),'agent':t('agents_tab'),'security':'Security','root':'Root'}[currentOpenChannel] || t('md_all');
    // Thinking bubble v chatu — viditelné i po zavření modalu
    const thinking = typeof _addThinkingBubble === 'function' ? _addThinkingBubble() : null;
    appendMessage(`<i class="fa-solid fa-robot" style="color:#a855f7;"></i> <b>${t('md_ai_summary')}</b> — ${t('md_category_lc')}: <b>${chLabel}</b>…`, 'user');

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 180000);
    try {
        const r = await fetch('/api/analyze/active_issues', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({channel: currentOpenChannel}),
            signal: ctrl.signal
        });
        const d = await r.json();
        const reply = d.reply || d.error || '?';
        if (thinking) thinking.remove();
        const el = document.getElementById('batch-ai-result');
        if (el) el.innerHTML = `<div style="margin-bottom:6px;font-size:.72em;text-transform:uppercase;color:rgba(168,85,247,.8);letter-spacing:.07em;"><i class="fa-solid fa-robot"></i> ${t('md_ai_summary')} — ${chLabel}</div>${reply}`;
        appendMessage(reply, 'bot');
    } catch (e) {
        if (thinking) thinking.remove();
        const msg = e.name === 'AbortError' ? t('md_timeout_3min') : t('md_network_error_detail', {msg: e});
        const el = document.getElementById('batch-ai-result');
        if (el) el.innerHTML = `<span style="color:var(--error)">${msg}</span>`;
        appendMessage(`<span style="color:var(--error)">${t('md_ai_summary')}: ${msg}</span>`, 'bot');
    } finally {
        clearTimeout(timer);
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-robot"></i> ' + t('md_ai_summary'); }
    }
}

async function _correlateAiAnalyze() {
    const btn = document.getElementById('correlate-ai-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>'; }
    const body = document.getElementById('dedicated-modal-body');
    const placeholder = document.createElement('div');
    placeholder.id = 'correlate-ai-result';
    placeholder.style.cssText = 'background:rgba(0,120,212,.08);border:1px solid rgba(0,120,212,.3);border-radius:6px;padding:12px;margin-bottom:10px;font-size:.85em;';
    placeholder.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_correlating');
    if (body) body.insertAdjacentElement('afterbegin', placeholder);

    const chLabel = {'infra':t('mynotify_cat_infra'),'agent':t('agents_tab'),'security':'Security','root':'Root'}[currentOpenChannel] || t('md_all');
    const thinking = typeof _addThinkingBubble === 'function' ? _addThinkingBubble() : null;
    appendMessage(`<i class="fa-solid fa-link" style="color:#0078d4;"></i> <b>${t('md_ai_correlation')}</b> — ${t('md_category_lc')}: <b>${chLabel}</b>…`, 'user');

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 180000);
    try {
        const r = await fetch('/api/analyze/correlate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({channel: currentOpenChannel}),
            signal: ctrl.signal
        });
        const d = await r.json();
        const reply = d.reply || d.error || '?';
        if (thinking) thinking.remove();
        const el = document.getElementById('correlate-ai-result');
        if (el) el.innerHTML = `<div style="margin-bottom:6px;font-size:.72em;text-transform:uppercase;color:rgba(0,120,212,.8);letter-spacing:.07em;"><i class="fa-solid fa-link"></i> ${t('md_ai_correlation')} — ${chLabel}</div>${reply}`;
        appendMessage(reply, 'bot');
    } catch(e) {
        if (thinking) thinking.remove();
        const msg = e.name === 'AbortError' ? t('md_timeout_3min') : t('md_error_detail', {msg: e});
        const el = document.getElementById('correlate-ai-result');
        if (el) el.innerHTML = `<span style="color:var(--error)">${msg}</span>`;
        appendMessage(`<span style="color:var(--error)">${t('md_ai_correlation')}: ${msg}</span>`, 'bot');
    } finally {
        clearTimeout(timer);
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-link"></i> ' + t('md_correlation'); }
    }
}

// 168: Auto-clustering issues — tlačítko "Clustery" v hlavičce issues modalu.
// Funkce chyběla (onclick volal neexistující _autoClusterAnalyze → ReferenceError),
// přestože backend /api/analyze/auto_clusters existoval.
async function _autoClusterAnalyze() {
    const btn = document.getElementById('auto-cluster-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>'; }
    const body = document.getElementById('dedicated-modal-body');
    document.getElementById('auto-cluster-result')?.remove();
    const box = document.createElement('div');
    box.id = 'auto-cluster-result';
    box.style.cssText = 'background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.3);border-radius:6px;padding:12px;margin-bottom:10px;font-size:.85em;';
    box.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_finding_clusters');
    if (body) body.insertAdjacentElement('afterbegin', box);

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 180000);
    try {
        const r = await fetch('/api/analyze/auto_clusters', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({channel: currentOpenChannel}), signal: ctrl.signal
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = await r.json();
        const clusters = d.clusters || [];
        if (!clusters.length) {
            box.innerHTML = `<span style="color:var(--text-muted);">${_escape(d.message || t('md_no_clusters'))}</span>`;
            return;
        }
        box.innerHTML =
            `<div style="margin-bottom:8px;font-size:.72em;text-transform:uppercase;color:rgba(16,185,129,.9);letter-spacing:.07em;">
                <i class="fa-solid fa-object-group"></i> ${t('md_clusters')} (${clusters.length})</div>` +
            clusters.map(c => `
                <div style="padding:7px 10px;margin-bottom:6px;background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:4px;">
                    <b>${_escape(c.label || c.id || '?')}</b>
                    <span style="color:var(--text-muted);font-size:.85em;"> · ${(c.issues || []).length} issues</span>
                    ${c.ai_summary ? `<div style="margin-top:4px;color:var(--text-muted);">${_escape(c.ai_summary)}</div>` : ''}
                    <div style="margin-top:4px;font-size:.85em;color:var(--text-muted);word-break:break-word;">
                        ${(c.issues || []).slice(0, 4).map(i => `${_escape(i.host || '?')}: ${_escape((i.last_line || '').slice(0, 70))}`).join('<br>')}
                        ${(c.issues || []).length > 4 ? `<br><i>${t('md_n_more', {n: (c.issues || []).length - 4})}</i>` : ''}
                    </div>
                </div>`).join('');
    } catch (e) {
        const msg = e.name === 'AbortError' ? t('md_timeout_3min') : t('md_error_detail', {msg: e.message || e});
        box.innerHTML = `<span style="color:var(--error);">${_escape(msg)}</span>`;
    } finally {
        clearTimeout(timer);
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-object-group"></i> ' + t('md_clusters'); }
    }
}

// 055: AI návrh custom patternů — tlačítko "Navrhnout" v Patterns modalu.
// Stejný případ: onclick volal neexistující _suggestPatterns.
async function _suggestPatterns() {
    const btn = document.getElementById('pat-suggest-btn');
    const out = document.getElementById('pat-suggestions');
    if (!out) return;
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>'; }
    out.style.display = 'flex';
    out.innerHTML = '<span style="color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_ai_analyzing_history') + '</span>';

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 180000);
    try {
        const r = await fetch('/api/patterns/suggest', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: '{}', signal: ctrl.signal
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = await r.json();
        const sug = d.suggestions || [];
        if (!sug.length) {
            out.innerHTML = `<span style="color:var(--text-muted);">${_escape(d.message || d.error || t('md_no_suggestions'))}</span>`;
            return;
        }
        out.innerHTML = sug.map((s, idx) => `
            <div style="padding:8px 10px;background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:4px;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <b>${_escape(s.name || t('md_suggestion_n', {n: idx + 1}))}</b>
                    <button onclick="_applySuggestedPattern(${idx})" style="padding:3px 10px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.8em;white-space:nowrap;">
                        <i class="fa-solid fa-plus"></i> ${t('md_apply')}</button>
                </div>
                <code style="display:block;margin-top:4px;font-size:.8em;color:var(--code-text);word-break:break-all;">${_escape(s.pattern || '')}</code>
                <div style="margin-top:3px;font-size:.8em;color:var(--text-muted);">
                    plugin: ${_escape(s.plugin || '?')} · ${t('md_channel_lc')}: ${_escape(s.channel || 'agent')}
                    ${s.reason ? `<br>${_escape(s.reason)}` : ''}
                </div>
            </div>`).join('');
        window._patSuggestions = sug;   // pro _applySuggestedPattern
    } catch (e) {
        const msg = e.name === 'AbortError' ? t('md_timeout_3min') : t('md_error_detail', {msg: e.message || e});
        out.innerHTML = `<span style="color:var(--error);">${_escape(msg)}</span>`;
    } finally {
        clearTimeout(timer);
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> ' + t('md_suggest'); }
    }
}

/** Předvyplní formulář patternu návrhem od AI (uživatel potvrdí ručně). */
function _applySuggestedPattern(idx) {
    const s = (window._patSuggestions || [])[idx];
    if (!s) return;
    const set = (id, val) => { const el = document.getElementById(id); if (el && val != null) el.value = val; };
    set('pat-name', s.name);
    set('pat-plugin', s.plugin);
    set('pat-pattern', s.pattern);
    set('pat-channel', s.channel || 'agent');
    document.getElementById('pat-name')?.scrollIntoView({behavior: 'smooth', block: 'center'});
}

// ---- Action Audit Log Modal ----
let _auditData = [];

async function openActionAuditModal() {
    document.getElementById('action-audit-modal').style.display = 'flex';
    await loadActionAuditLog();
}

function closeActionAuditModal() {
    document.getElementById('action-audit-modal').style.display = 'none';
}

async function loadActionAuditLog() {
    const body = document.getElementById('audit-log-body');
    body.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch('/api/actions/audit_log?limit=200');
        const d = await r.json();
        _auditData = d.audit || [];
        _renderAuditLog(_auditData);
    } catch (e) {
        body.innerHTML = `<div style="color:var(--error); padding:16px;">${t('load_error_detail', {msg: e})}</div>`;
    }
}

function _renderAuditLog(rows) {
    const body = document.getElementById('audit-log-body');
    if (!rows.length) {
        body.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-muted);">${t('md_no_records')}</div>`;
        return;
    }
    const eventColors = { approved: 'var(--success)', executed: '#0078d4', rejected: 'var(--error)', expired: 'var(--text-muted)', reviewed: '#fa8231' };
    body.innerHTML = rows.map(r => {
        const col = eventColors[r.event] || 'var(--text-muted)';
        const ts = r.at ? fmtTs(r.at) : '-';
        const cmd = r.command ? `<code style="font-size:0.8em; color:var(--accent);">${_escape(r.command)}</code>` : '';
        const risk = r.risk_score != null ? `<span style="color:${r.risk_score > 60 ? 'var(--error)' : 'var(--warning)'}; font-size:0.78em;"> risk:${r.risk_score}</span>` : '';
        const node = r.node ? `<span style="color:var(--text-muted); font-size:0.8em;">${_escape(r.node)}</span>` : '';
        return `<div style="display:flex; gap:10px; padding:8px 10px; margin-bottom:4px; background:var(--panel); border:1px solid var(--border); border-left:3px solid ${col}; border-radius:4px; align-items:flex-start; font-size:0.85em;" data-audit-row>
            <div style="min-width:100px; color:var(--text-muted);">${ts}</div>
            <div style="min-width:70px; font-weight:700; color:${col};">${r.event || '-'}</div>
            <div style="min-width:80px; color:var(--text-muted);">${_escape(r.actor || '-')}</div>
            <div style="flex:1; min-width:0;">${node} ${cmd}${risk}</div>
            <div style="min-width:44px; text-align:right; color:var(--text-muted); font-size:0.75em;">#${r.action_id}</div>
        </div>`;
    }).join('');
}

function _auditFilter(q) {
    const lq = q.toLowerCase();
    const filtered = lq ? _auditData.filter(r =>
        (r.command || '').toLowerCase().includes(lq) ||
        (r.actor || '').toLowerCase().includes(lq) ||
        (r.event || '').toLowerCase().includes(lq) ||
        (r.node || '').toLowerCase().includes(lq)
    ) : _auditData;
    _renderAuditLog(filtered);
}

// ---- Autofix Modal ----
let _autofixHtml = '';

function openAutofixModal(b64Payload) {
    _autofixHtml = '';
    document.getElementById('autofix-tochat-btn').style.display = 'none';
    document.getElementById('autofix-modal-body').innerHTML = `
        <div style="text-align:center; padding:32px 20px;">
            <i class="fa-solid fa-spinner fa-spin" style="font-size:2em; color:#a855f7; display:block; margin-bottom:14px;"></i>
            <div style="color:var(--text-muted,#888); font-size:0.92em;">AI is analyzing the issue…</div>
        </div>`;
    document.getElementById('autofix-modal').style.display = 'flex';
    _runAutofix(b64Payload);
}

function closeAutofixModal() {
    document.getElementById('autofix-modal').style.display = 'none';
}

async function _runAutofix(b64Payload) {
    try {
        const decoded = atob(b64Payload);
        const res = await fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: 'autofix_text ' + decoded }),
        });
        const d = await res.json();
        _autofixHtml = d.reply || '<span style="color:var(--error,#dc3545)">No response from AI.</span>';
        document.getElementById('autofix-modal-body').innerHTML = `<div style="padding:4px 2px;">${_autofixHtml}</div>`;
        document.getElementById('autofix-tochat-btn').style.display = '';
    } catch (e) {
        document.getElementById('autofix-modal-body').innerHTML =
            `<div style="color:var(--error,#dc3545); padding:16px;">Connection error: ${_escape(String(e))}</div>`;
    }
}

function sendAutofixToChat() {
    if (_autofixHtml) appendMessage(_autofixHtml, 'ai');
}

function _riskBadge(score) {
    let color = 'var(--success)', label = 'safe';
    if (score >= 70) { color = 'var(--error)'; label = 'block'; }
    else if (score >= 30) { color = '#ffc107'; label = 'review'; }
    return `<span style="display:inline-block; min-width:56px; padding:3px 6px; border-radius:4px; background:${color}; color:#000; font-weight:bold; text-align:center;">${score} ${label}</span>`;
}

function _escape(s) {
    return String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function loadPendingActions(isAutoRefresh = false) {
    const tbody = document.getElementById('pending-actions-tbody');
    const empty = document.getElementById('pending-actions-empty');
    const table = document.getElementById('pending-actions-table');
    if (!isAutoRefresh) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding:20px; color:#666;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading')}</td></tr>`;
    }
    try {
        const res = await fetch('/api/v1/actions?status=pending&mode=dry_run');
        const data = await res.json();
        const list = data.actions || [];
        if (list.length === 0) {
            tbody.innerHTML = '';
            empty.style.display = 'block';
            table.style.display = 'none';
            return;
        }
        empty.style.display = 'none';
        table.style.display = '';
        const isViewer = (window.currentRole === 'viewer');
        list.forEach(a => { _actionCache[a.id] = a; });
        tbody.innerHTML = list.map(a => {
            const reasons = (a.risk_reasons || []).map(_escape).join(', ');
            const dry = a.dry_run_output ? `<tr><td colspan="${isViewer ? 5 : 6}" style="padding:0 8px 8px;"><div style="padding:6px; background:rgba(255,255,255,0.04); border-left:2px solid var(--accent); font-family:monospace; font-size:0.78em; white-space:pre-wrap;">${_escape(a.dry_run_output)}</div></td></tr>` : '';
            const editRowId = `edit-row-${a.id}`;
            const reanalyzeSource = a.raw_line || a.reason || '';
            const reanalyzeB64 = btoa(unescape(encodeURIComponent(reanalyzeSource)));
            const _abtn = (onclick, color, icon, title) =>
                `<button onclick="${onclick}" title="${title}" style="width:32px;height:32px;display:inline-flex;align-items:center;justify-content:center;background:transparent;border:1px solid ${color};color:${color};border-radius:4px;cursor:pointer;flex-shrink:0;"><i class="${icon}"></i></button>`;
            const actionsBtns = isViewer ? '' : `
                    <td style="padding:8px;">
                        <div style="display:flex;flex-wrap:wrap;gap:4px;justify-content:flex-end;">
                        ${_abtn(`executePendingAction(${a.id})`, 'var(--success)', 'fa-solid fa-play', t('execute_title'))}
                        ${_abtn(`toggleEditCmd(${a.id})`, '#a855f7', 'fa-solid fa-pen', t('edit_command_title'))}
                        ${_abtn(`openAutofixModal('${reanalyzeB64}')`, '#888', 'fa-solid fa-rotate', t('reanalyze_title'))}
                        ${_abtn(`reviewPendingAction(${a.id})`, 'var(--success)', 'fa-solid fa-eye', t('mark_reviewed_title'))}
                        ${_abtn(`_actionAddToAllowed(${a.id}, false)`, 'var(--accent)', 'fa-solid fa-shield-halved', t('md_add_to_allowed'))}
                        ${_abtn(`_actionAddToAllowed(${a.id}, true)`, '#ffc107', 'fa-solid fa-bolt', t('md_add_auto_exec'))}
                        ${_abtn(`deletePendingAction(${a.id})`, 'var(--error)', 'fa-solid fa-trash', t('delete_btn'))}
                        </div>
                    </td>`;
            return `
                <tr style="border-bottom:${dry ? 'none' : '1px solid var(--border)'}; vertical-align:top;">
                    <td style="padding:8px; color:#888;">${a.id}</td>
                    <td style="padding:8px;"><b>${_escape(a.node)}</b><br><small style="opacity:0.6;">${_escape(a.cluster)}</small></td>
                    <td style="padding:8px; max-width:220px;">
                        <code style="background:rgba(255,255,255,0.05); padding:2px 5px; border-radius:3px; word-break:break-all;">${_escape(a.command)}</code>
                        ${isViewer ? '' : `<div id="${editRowId}" style="display:none; margin-top:5px;">
                            <input id="editcmd-${a.id}" value="${_escape(a.command)}" style="width:calc(100% - 58px); background:var(--code-bg,#1a1a1a); color:var(--code-text,#e0e0e0); border:1px solid var(--border,#444); border-radius:3px; padding:4px 6px; font-family:monospace; font-size:0.85em;">
                            <button onclick="saveActionCmd(${a.id})" style="background:#6f42c1; color:white; border:none; padding:4px 8px; border-radius:3px; cursor:pointer; margin-left:3px; font-size:0.82em;">Save</button>
                        </div>`}
                    </td>
                    <td style="padding:8px; max-width:200px;">${_escape(a.reason)}${reasons ? `<br><small style="color:#ffc107;">${reasons}</small>` : ''}</td>
                    <td style="padding:8px; text-align:center;">${_riskBadge(a.risk_score || 0)}</td>
                    ${actionsBtns}
                </tr>${dry}`;
        }).join('');
    } catch (e) {
        if (!isAutoRefresh) {
            tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding:20px; color:var(--error);">${t('load_error_detail', {msg: _escape(e.message || e)})}</td></tr>`;
        }
    }
}

async function reviewPendingAction(aid) {
    try {
        const res = await fetch(`/api/v1/actions/${aid}/review`, { method: 'POST' });
        if (!res.ok) {
            const j = await res.json().catch(() => ({}));
            _uiAlert(j.reply || `HTTP ${res.status}`);
            return;
        }
        loadPendingActions(true);
    } catch (e) { _uiAlert('Network error: ' + e); }
}

async function rejectPendingAction(aid) {
    if (!confirm(t('confirm_reject_proposal', {id: aid}))) return;
    try {
        const res = await fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: `reject ${aid}` }),
        });
        if (!res.ok) { _uiAlert(`HTTP ${res.status}`); return; }
        loadPendingActions(true);
    } catch (e) { _uiAlert('Network error: ' + e); }
}

const _actionCache = {};
let _pendingExecuteId = null;

function executePendingAction(aid) {
    _pendingExecuteId = aid;
    const a = _actionCache[aid] || {};
    document.getElementById('aem-command').textContent = a.command || String(aid);
    document.getElementById('aem-node').textContent    = a.node    || '—';
    document.getElementById('aem-cluster').textContent = a.cluster || '—';
    document.getElementById('aem-reason').textContent  = a.reason  || '—';
    document.getElementById('aem-risk').innerHTML      = _riskBadge(a.risk_score || 0);
    const outEl = document.getElementById('aem-output');
    outEl.style.display = 'none';
    outEl.textContent = '';
    const btn = document.getElementById('aem-confirm-btn');
    btn.disabled = false;
    btn.innerHTML = '<i class="fa-solid fa-play"></i> ' + t('ssh_run');
    document.getElementById('action-execute-modal').style.display = 'flex';
}

function cancelActionExecute() {
    document.getElementById('action-execute-modal').style.display = 'none';
    _pendingExecuteId = null;
}

async function confirmActionExecute() {
    if (!_pendingExecuteId) return;
    const aid = _pendingExecuteId;
    const btn = document.getElementById('aem-confirm-btn');
    btn.disabled = true;
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_running');
    try {
        const res = await fetch(`/api/v1/actions/${aid}/execute`, { method: 'POST' });
        const d = await res.json();
        const outEl = document.getElementById('aem-output');
        if (d.output) {
            outEl.textContent = d.output;
            outEl.style.display = 'block';
        }
        if (d.status === 'ok') {
            outEl.textContent = (d.output && d.output.trim()) ? d.output : t('md_cmd_ok_no_output');
            outEl.style.color = '';
            outEl.style.display = 'block';
            btn.innerHTML = '<i class="fa-solid fa-check"></i> ' + t('mynotify_done');
            btn.disabled = true;
            loadPendingActions(true);
        } else {
            btn.disabled = false;
            btn.innerHTML = '<i class="fa-solid fa-play"></i> ' + t('ssh_run');
            outEl.style.color = 'var(--error,#dc3545)';
            outEl.style.display = 'block';
            loadPendingActions(true);
        }
    } catch (e) {
        cancelActionExecute();
        _uiAlert(t('settings_network_error') + ' ' + e);
    }
}

async function deletePendingAction(aid) {
    if (!confirm(t('confirm_delete_action', {id: aid}))) return;
    try {
        const res = await fetch(`/api/v1/actions/${aid}/delete`, { method: 'POST' });
        const d = await res.json();
        if (d.status === 'ok') loadPendingActions(true);
        else _uiAlert(t('delete_failed'));
    } catch (e) { _uiAlert(t('settings_network_error') + ' ' + e); }
}

function toggleEditCmd(aid) {
    const row = document.getElementById(`edit-row-${aid}`);
    if (row) row.style.display = row.style.display === 'none' ? 'block' : 'none';
}

async function saveActionCmd(aid) {
    const inp = document.getElementById(`editcmd-${aid}`);
    if (!inp) return;
    const cmd = inp.value.trim();
    if (!cmd) return;
    try {
        const res = await fetch(`/api/v1/actions/${aid}/update-command`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ command: cmd }),
        });
        const d = await res.json();
        if (d.status === 'ok') loadPendingActions(true);
        else _uiAlert('Update failed.');
    } catch (e) { _uiAlert('Network error: ' + e); }
}

// ---- Allowed Commands Modal ----

let allowedCmdsInterval = null;

function openAllowedCmdsModal() {
    document.getElementById('allowed-cmds-modal').style.display = 'flex';
    loadAllowedCmds();
}

function closeAllowedCmdsModal() {
    document.getElementById('allowed-cmds-modal').style.display = 'none';
}

async function loadAllowedCmds() {
    const tbody = document.getElementById('allowed-cmds-tbody');
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:12px;color:var(--text-muted,#888);"><i class="fa-solid fa-spinner fa-spin"></i></td></tr>';
    try {
        const res = await fetch('/api/v1/allowed-commands');
        const d = await res.json();
        const rules = d.rules || [];
        if (!rules.length) {
            tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted,#888);padding:14px;">${t('no_rules_yet')}</td></tr>`;
            return;
        }
        tbody.innerHTML = rules.map(r => `
            <tr style="border-bottom:1px solid var(--border,#333); vertical-align:middle;">
                <td style="padding:7px 8px;"><code style="font-size:0.85em;">${_escape(r.pattern)}</code></td>
                <td style="padding:7px 8px;">${_escape(r.description || '')}</td>
                <td style="padding:7px 8px; text-align:center;">${r.auto_execute ? '<span style="color:var(--success,#28a745);">✅ Yes</span>' : '<span style="color:var(--text-muted,#888);">—</span>'}</td>
                <td style="padding:7px 8px; text-align:center;">${r.risk_max}</td>
                <td style="padding:7px 8px; font-size:0.82em; color:var(--text-muted,#888);">${_escape(r.note || '')}</td>
                <td style="padding:7px 8px; white-space:nowrap;">
                    <button onclick="toggleRuleAuto(${r.id}, ${r.auto_execute ? 0 : 1})" style="background:transparent;border:1px solid var(--border,#444);color:var(--text-main,#ccc);border-radius:3px;padding:3px 8px;cursor:pointer;font-size:0.8em;">${r.auto_execute ? 'Disable' : 'Enable'} auto</button>
                    <button onclick="deleteAllowedCmd(${r.id})" style="background:transparent;border:1px solid var(--error,#dc3545);color:var(--error,#dc3545);border-radius:3px;padding:3px 8px;cursor:pointer;font-size:0.8em;margin-left:4px;">${t('rule_delete_btn')}</button>
                </td>
            </tr>`).join('');
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="5" style="color:var(--error,#dc3545);padding:12px;">${t('rules_load_error', {msg: _escape(String(e))})}</td></tr>`;
    }
}

async function addAllowedCmd() {
    const pattern = document.getElementById('new-ac-pattern').value.trim();
    const desc = document.getElementById('new-ac-desc').value.trim();
    const autoExec = document.getElementById('new-ac-auto').checked;
    const riskMax = parseInt(document.getElementById('new-ac-risk').value) || 30;
    const note = document.getElementById('new-ac-note').value.trim();
    if (!pattern) { _uiAlert('Pattern is required.'); return; }
    try {
        const res = await fetch('/api/v1/allowed-commands', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pattern, description: desc, auto_execute: autoExec, risk_max: riskMax, note }),
        });
        const d = await res.json();
        if (d.status === 'ok') {
            document.getElementById('new-ac-pattern').value = '';
            document.getElementById('new-ac-desc').value = '';
            document.getElementById('new-ac-note').value = '';
            document.getElementById('new-ac-auto').checked = false;
            document.getElementById('new-ac-risk').value = '30';
            loadAllowedCmds();
        } else {
            _uiAlert(d.reply || 'Failed to add rule.');
        }
    } catch (e) { _uiAlert('Network error: ' + e); }
}

async function deleteAllowedCmd(id) {
    if (!confirm(t('confirm_delete_rule'))) return;
    try {
        const res = await fetch(`/api/v1/allowed-commands/${id}`, { method: 'DELETE' });
        const d = await res.json();
        if (d.status === 'ok') loadAllowedCmds();
    } catch (e) { _uiAlert('Network error: ' + e); }
}

async function toggleRuleAuto(id, newVal) {
    try {
        const res = await fetch(`/api/v1/allowed-commands/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ auto_execute: !!newVal }),
        });
        const d = await res.json();
        if (d.status === 'ok') loadAllowedCmds();
    } catch (e) { _uiAlert('Network error: ' + e); }
}

let clientRefreshInterval = null;

function openClientModal() {
    document.getElementById('client-modal').style.display = 'flex';
    loadClientList(false);
    if (clientRefreshInterval) clearInterval(clientRefreshInterval);
    clientRefreshInterval = setInterval(() => loadClientList(true), 5000);
}

function closeClientModal() {
    document.getElementById('client-modal').style.display = 'none';
    if (clientRefreshInterval) clearInterval(clientRefreshInterval);
}

async function loadClientList(isAutoRefresh = false) {
    const tbody = document.getElementById('client-table-body');
    if (!isAutoRefresh) tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:20px; color:#666;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('checking_clients')}</td></tr>`;
    
    try {
        const res = await fetch('/api/metrics?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        const data = await res.json();
        const clients = data.system?.active_clients || [];
        
        if(clients.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:20px; color:#666;">${t('no_clients')}</td></tr>`;
            return;
        }
        
        let newHtml = '';
        clients.forEach(c => {
            // Poskytovatel se driv zjistoval dotazem z prohlizece na ip-api.com:
            // CSP (connect-src 'self') ho vzdy zablokovala a IP adresy uzivatelu
            // by jinak odchazely tretí strane. Zustava jen oznaceni mistni site.
            const isLocal = c.ip.startsWith('192.168.') || c.ip.startsWith('10.') || c.ip === '127.0.0.1';
            // Jmeno z DNS, uzivatel VPN, zeme/ISP — dohledava server (adresy.py).
            const ispInfo = c.ip_info ? _escape(c.ip_info) : (isLocal ? t('local_network') : '');

            // Detect device type and clean the username string
            const isMobile = c.user.includes(" (Mobil)");
            const cleanClientUser = c.user.replace(" (Mobil)", "").trim();

            const deviceIcon = isMobile
                ? `<i class="fa-solid fa-mobile-screen-button" title="${t('mobile_device')}" style="margin-right:6px;"></i>`
                : `<i class="fa-solid fa-desktop" title="${t('desktop_device')}" style="margin-right:6px;"></i>`;

            const cleanCurrentUser = (window.currentUsername || "").trim();
            
            let chatIconHtml = "";
            if (c.device_id !== window.currentClientIP) {
                chatIconHtml = `<i class="fa-solid fa-comments" style="color:var(--accent); cursor:pointer; margin-right:10px; font-size:1.25em; transition: 0.2s;" onmouseover="this.style.opacity='0.7'" onmouseout="this.style.opacity='1'" title="${t('direct_chat_device')}" onclick="closeClientModal(); openDirectChat('${cleanClientUser}', '${c.device_id}')"></i>`;
            }

            newHtml += `
                <tr style="border-bottom:1px solid var(--border);">
                    <td style="padding:10px; font-weight:bold; color:var(--accent);">${deviceIcon} ${cleanClientUser}</td>
                    <td style="padding:10px; font-family:monospace; color:#aaa;">
                        ${c.ip}<br>
                        <small style="color:#777; font-family:var(--font);">${ispInfo}</small>
                    </td>
                    <td style="padding:10px; color:#aaa;">
                        ${c.connected_since}<br>
                        <small style="color:#666;">${t('last_ping', {time: c.last_seen})}</small>
                    </td>
                    <td style="padding:10px; text-align:center; display:flex; align-items:center; justify-content:center; gap:4px; height:60px; border-bottom:none;">
                        ${chatIconHtml}
                        <span style="color:var(--success); font-weight:bold;">● ONLINE</span>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = newHtml;

    } catch(e) {
        if (!isAutoRefresh) tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:20px; color:var(--error);">${t('api_comm_error')}</td></tr>`;
    }
}

async function updateClientIndicatorColor() {
    try {
        const res = await fetch('/api/metrics?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        const data = await res.json();
        const count = (data.system?.active_clients || []).length;
        const indEl = document.getElementById('client-status-indicator');
        
        if (indEl) {
            if (count > 0) {
                indEl.className = 'badge badge-client active'; 
                indEl.querySelector('span').innerText = ` ${count}`;
            } else {
                indEl.className = 'badge badge-client'; 
                indEl.querySelector('span').innerText = ' 0';
            }
        }
    } catch (e) {
        console.error("Failed to fetch client counts:", e);
    }
}

setInterval(updateClientIndicatorColor, 5000);
updateClientIndicatorColor();

async function updateAgentsMgrBadge() {
    const el = document.getElementById('agents-mgr-indicator');
    if (!el) return;
    try {
        const res = await fetch('/api/agents/list');
        const data = await res.json();
        if (data.status !== 'ok') return;
        const allAgents = data.agents || [];
        // Exclude hw/alert category nodes — they have their own badges
        const agents = allAgents.filter(a => !['hw', 'alert', 'overwatch'].includes(a.category));
        const total = agents.length;
        const online = agents.filter(a => a.status === 'ONLINE').length;
        el.querySelector('span').innerText = ` ${online}/${total}`;
        // Badge color only reflects monitored agents (ignore_offline=false)
        const monitored = agents.filter(a => !a.ignore_offline);
        const monOnline = monitored.filter(a => a.status === 'ONLINE').length;
        if (total === 0) {
            el.className = 'badge badge-agents';
        } else if (monOnline === monitored.length) {
            el.className = 'badge badge-agents online';
        } else if (monOnline > 0) {
            el.className = 'badge badge-agents partial';
        } else {
            el.className = 'badge badge-agents offline';
        }
    } catch (e) {
        console.error("Failed to fetch agent counts:", e);
    }
}

setInterval(updateAgentsMgrBadge, 10000);
updateAgentsMgrBadge();

// ==========================================================================
// P2P CHAT ENGINE (DEVICE-TO-DEVICE)
// ==========================================================================
let currentDirectChatTargetIP = null;
let currentDirectChatTargetName = null;

function openDirectChat(targetUser, targetIP) {
    currentDirectChatTargetName = targetUser.replace(" (Mobil)", "").trim();
    currentDirectChatTargetIP = targetIP;
    
    document.getElementById('direct-chat-target-title').innerText = `${currentDirectChatTargetName} (${targetIP})`;
    document.getElementById('direct-chat-body').innerHTML = `<div style="color:var(--text-muted); text-align:center; font-size:0.8em; padding:5px; border-bottom:1px dashed var(--border); margin-bottom:5px;">${t('p2p_chat_notice')}</div>`;
    document.getElementById('direct-chat-modal').style.display = 'flex';
    setTimeout(() => document.getElementById('direct-chat-input').focus(), 100);
}

function closeDirectChatModal() {
    document.getElementById('direct-chat-modal').style.display = 'none';
    currentDirectChatTargetIP = null;
    currentDirectChatTargetName = null;
}

function sendDirectMessageClick() {
    const inputEl = document.getElementById('direct-chat-input');
    const text = inputEl.value.trim();
    if (!text || !currentDirectChatTargetIP) return;

    socket.emit('send_private_msg', {
        target: currentDirectChatTargetIP,       
        sender: window.currentUsername,          
        sender_ip: window.currentClientIP,       
        message: text
    });

    appendDirectBubble(text, 'user', currentDirectChatTargetName);
    inputEl.value = '';
}

const chatInput = document.getElementById('direct-chat-input');
if (chatInput) {
    chatInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') sendDirectMessageClick();
    });
}

function appendDirectBubble(text, sender, senderName) {
    const bodyEl = document.getElementById('direct-chat-body');
    if (!bodyEl) return;
    
    const div = document.createElement('div');
    div.style.maxWidth = '85%';
    div.style.padding = '8px 12px';
    div.style.borderRadius = '6px';
    div.style.fontSize = '0.9em';
    div.style.lineHeight = '1.4';
    div.style.wordBreak = 'break-word';
    div.style.marginBottom = '8px';
    
    if (sender === 'user') {
        div.style.alignSelf = 'flex-end';
        div.style.background = 'var(--msg-user)';
        div.style.color = 'var(--msg-user-text)';
        div.style.borderBottomRightRadius = '2px';
    } else {
        div.style.alignSelf = 'flex-start';
        div.style.background = 'var(--card-bg)';
        div.style.border = '1px solid var(--border)';
        div.style.color = 'var(--text-main)';
        div.style.borderBottomLeftRadius = '2px';
        div.innerHTML = `<small style="display:block; font-size:0.7em; color:var(--text-muted); margin-bottom:4px;">${senderName}</small>`;
    }
    
    div.appendChild(document.createTextNode(text));
    bodyEl.appendChild(div);
    setTimeout(() => { bodyEl.scrollTop = bodyEl.scrollHeight; }, 50);
}

socket.on('receive_private_msg', (data) => {
    if (!currentDirectChatTargetIP || currentDirectChatTargetIP !== data.sender_ip) {
        openDirectChat(data.sender, data.sender_ip);
        try {
            const audio = new Audio("https://actions.google.com/sounds/v1/alarms/beep_short.ogg");
            audio.volume = 1.0;
            audio.play().catch(() => {});
        } catch(e) {}
    }
    appendDirectBubble(data.message, 'bot', data.sender);
});

let _rootAuditData = [];
let _raBy = (() => { try { return localStorage.getItem('ra_by') || 'osoba'; } catch (e) { return 'osoba'; } })();
const _raZavrene = new Set();

function _fmtDuration(startStr, endStr) {
    try {
        const start = new Date(startStr).getTime();
        const end = endStr ? new Date(endStr).getTime() : Date.now();
        const secs = Math.round((end - start) / 1000);
        if (secs < 0) return '—';
        if (secs < 60) return `${secs}s`;
        if (secs < 3600) return `${Math.floor(secs/60)}m ${secs%60}s`;
        if (secs < 86400) return `${Math.floor(secs/3600)}h ${Math.floor((secs%3600)/60)}m`;
        return `${Math.floor(secs/86400)}d ${Math.floor((secs%86400)/3600)}h`;
    } catch { return '—'; }
}

function openRootAudit() {
    const modal = document.getElementById('root-audit-modal');
    if (modal) modal.style.display = 'flex';
    document.querySelectorAll('#root-audit-modal .ra-seg button').forEach(b => b.classList.toggle('active', b.dataset.raBy === _raBy));
    fetch('/api/root_audit?format=v2')
        .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(d => {
            _rootAuditData = d.rows || [];
            const tot = document.getElementById('ra-total');
            if (tot) tot.textContent = `(${d.total ?? _rootAuditData.length})`;
            _renderRootAudit();
        })
        .catch(err => {
            console.error(t('root_audit_load_error'), err);
            document.getElementById('root-audit-list').innerHTML =
                `<div class="ra-empty" style="color:var(--error);"><i class="fa-solid fa-circle-exclamation"></i> ${t('load_error')}</div>`;
        });
}

function _raSeskup(by) {
    _raBy = by;
    try { localStorage.setItem('ra_by', by); } catch (e) {}
    document.querySelectorAll('#root-audit-modal .ra-seg button').forEach(b => b.classList.toggle('active', b.dataset.raBy === by));
    _renderRootAudit();
}

// Kdo to byl: vlastnik klice / uzivatel VPN / neznamy klic / heslo / nezname.
function _raOsoba(r) {
    const o = r.osoba || {kind: 'unknown', label: ''};
    if (o.kind === 'key') return {txt: o.label, cls: 'ok', ik: 'fa-key'};
    if (o.kind === 'vpn') return {txt: t('ra_vpn_user', {u: o.label}), cls: 'info', ik: 'fa-shield-halved'};
    if (o.kind === 'unknown_key') return {txt: t('ra_unknown_key'), cls: 'warn', ik: 'fa-key', sub: o.label};
    if (o.kind === 'password') return {txt: t('ra_heslo'), cls: 'bad', ik: 'fa-lock-open'};
    return {txt: t('ra_unknown_person'), cls: '', ik: 'fa-circle-question'};
}

function _raZdrojChips(r) {
    const i = r.ip_info || {};
    const typ = {internal: [t('ra_internal'), ''], vpn: ['VPN', 'info'], public: [t('ra_external'), 'bad']}[i.type];
    let h = `<span class="ra-mono">${_escape(r.ip || '—')}</span>`;
    if (i.ptr) h += `<span class="ra-sub">${_escape(i.ptr)}${i.ptr_ok === false ? ' · ' + t('ra_ptr_bad') : ''}</span>`;
    h += '<div>';
    if (typ) h += `<span class="ra-chip ${typ[1]}">${typ[0]}</span>`;
    if (i.vpn_user) h += `<span class="ra-chip info"><i class="fa-solid fa-user"></i>${_escape(i.vpn_user)}</span>`;
    if (i.type === 'public' && (i.country || i.isp)) h += `<span class="ra-chip">${_escape([i.country, i.isp].filter(Boolean).join(' · '))}</span>`;
    if (r.jump) h += `<span class="ra-chip warn" title="${_escape(t('ra_jump_title'))}"><i class="fa-solid fa-route"></i>${t('ra_via_jump', {h: _escape(r.jump)})}</span>`;
    return h + '</div>';
}

function _raAuthChips(r) {
    const o = _raOsoba(r);
    let h = `<span class="ra-chip ${o.cls}"><i class="fa-solid ${o.ik}"></i>${_escape(o.txt)}</span>`;
    // Full fingerprint (no truncation) with a copy button.
    if (r.key_fp) h += `<span class="ra-sub ra-mono ra-fp">${_escape((r.key_type ? r.key_type + ' ' : '') + r.key_fp)}`
        + `<button type="button" class="ra-copy" data-fp="${_escape(r.key_fp)}" title="${_escape(t('ra_copy_fp'))}" aria-label="${_escape(t('ra_copy_fp'))}"`
        + ` onclick="event.stopPropagation(); shareIssue(this.dataset.fp, this)"><i class="fa-regular fa-copy"></i></button></span>`;
    else if (r.auth_method && r.auth_method !== 'password') h += `<span class="ra-sub">${_escape(r.auth_method)}</span>`;
    if (r.key_account && r.key_account !== 'root') h += `<span class="ra-sub">${t('ra_key_account', {a: _escape(r.key_account)})}</span>`;
    if (!r.auth_method && r.origin !== 'detector') h += `<span class="ra-sub">${t('ra_no_auth_info')}</span>`;
    return h;
}

function _raCas(d) {
    return d.toLocaleString(typeof currentLang !== 'undefined' && currentLang === 'en' ? 'en-GB' : 'cs-CZ',
        {day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit'});
}

function _raRadek(r, ukazStroj) {
    const cas = new Date(r.connected_at);
    const stav = r.is_active ? t('root_active_badge') : t('disconnected');
    return `<div class="ra-row${r.is_active ? ' active' : ''}">
        <div class="ra-time"><span class="ra-dot" title="${stav}"></span>${isNaN(cas) ? _escape(r.connected_at || '') : _raCas(cas)}
            <span class="ra-dur">${_fmtDuration(r.connected_at, r.disconnected_at)}${r.is_active ? ' · ' + stav : ''}</span></div>
        <div>${ukazStroj ? `<b>${_escape(r.server)}</b>` : ''}<span class="ra-sub ra-mono">root${r.tty ? '@' + _escape(r.tty) : ''}</span>
            ${r.origin === 'detector' ? `<span class="ra-sub"><i class="fa-solid fa-satellite-dish"></i> ${t('root_from_detector')}</span>` : ''}</div>
        <div>${_raZdrojChips(r)}</div>
        <div>${_raAuthChips(r)}</div>
    </div>`;
}

function _raFiltr(rows, aktivni, externi, q) {
    q = (q || '').trim().toLowerCase();
    return rows.filter(r => {
        if (aktivni && !r.is_active) return false;
        if (externi && !r.external) return false;
        if (!q) return true;
        const i = r.ip_info || {};
        return [r.server, r.ip, r.tty, (r.osoba || {}).label, r.jump, i.ptr, i.vpn_user, r.key_fp]
            .some(x => x && String(x).toLowerCase().includes(q));
    });
}

function _raKlic(r) {
    if (_raBy === 'server') return [r.server || '—', r.origin === 'detector' ? `${t('root_detector_label')} „${r.server}"` : r.server];
    if (_raBy === 'ip') { const i = r.ip_info || {}; return [r.ip || '—', (r.ip || '—') + (i.ptr ? ' · ' + i.ptr : '')]; }
    const o = _raOsoba(r);
    return [o.txt + '|' + (o.sub || ''), o.txt + (o.sub ? ' · ' + o.sub : '')];
}

function _renderRootAudit() {
    const el = document.getElementById('root-audit-list');
    const vse = _rootAuditData;
    const den = Date.now() - 86400000;
    const pocet = f => vse.filter(f).length;
    const osoby = new Set(vse.filter(r => (r.osoba || {}).kind === 'key' || (r.osoba || {}).kind === 'vpn').map(r => r.osoba.label));
    const dl = [
        ['act', pocet(r => r.is_active), t('ra_t_active')],
        ['', pocet(r => new Date(r.connected_at).getTime() >= den), t('ra_t_24h')],
        ['', osoby.size, t('ra_t_people')],
        [pocet(r => r.external) ? 'bad' : '', pocet(r => r.external), t('ra_t_external')],
        [pocet(r => (r.osoba || {}).kind === 'unknown_key') ? 'warn' : '', pocet(r => (r.osoba || {}).kind === 'unknown_key'), t('ra_t_unknown_keys')],
        [pocet(r => r.auth_method === 'password') ? 'bad' : '', pocet(r => r.auth_method === 'password'), t('ra_t_heslo')],
    ];
    document.getElementById('ra-tiles').innerHTML = dl.map(([c, n, l]) => `<div class="ra-tile ${c}"><b>${n}</b><span>${l}</span></div>`).join('');

    const data = _raFiltr(vse, document.getElementById('root-active-only')?.checked,
                          document.getElementById('ra-external-only')?.checked, document.getElementById('ra-search')?.value);
    const statsEl = document.getElementById('root-audit-stats');
    if (statsEl) statsEl.textContent = t('ra_shown', {n: data.length, total: vse.length});
    if (!data.length) {
        el.innerHTML = `<div class="ra-empty"><i class="fa-solid fa-circle-check" style="font-size:1.6em; color:var(--success); display:block; margin-bottom:8px;"></i>${t('no_root_sessions')}</div>`;
        return;
    }
    const skup = new Map();
    data.forEach(r => {
        const [k, nazev] = _raKlic(r);
        if (!skup.has(k)) skup.set(k, {nazev, rows: [], cls: _raBy === 'osoba' ? _raOsoba(r).cls : ''});
        skup.get(k).rows.push(r);
    });
    const poradi = [...skup.entries()].sort((a, b) =>
        (b[1].rows.filter(r => r.is_active).length - a[1].rows.filter(r => r.is_active).length) ||
        (new Date(b[1].rows[0].connected_at) - new Date(a[1].rows[0].connected_at)));
    const ik = {osoba: 'fa-user', server: 'fa-server', ip: 'fa-network-wired'}[_raBy];
    el.innerHTML = poradi.map(([k, g]) => {
        const akt = g.rows.filter(r => r.is_active).length;
        const gk = _raBy + ':' + k;
        const stroje = new Set(g.rows.map(r => r.server)).size;
        return `<div class="ra-group${akt ? ' has-active' : ''}${_raZavrene.has(gk) ? ' zavreno' : ''}" data-gk="${_escape(gk)}">
            <div class="ra-ghead" onclick="_raToggle(this)">
                <i class="fa-solid fa-chevron-down ra-chev"></i>
                <i class="fa-solid ${ik}" style="color:var(--text-muted);"></i>
                <span class="ra-gname">${_escape(g.nazev)}</span>
                ${g.cls ? `<span class="ra-chip ${g.cls}" style="margin:0;">${g.cls === 'ok' ? t('ra_known') : g.cls === 'warn' ? t('ra_unknown_key') : g.cls === 'bad' ? t('ra_heslo') : 'VPN'}</span>` : ''}
                <span class="ra-gmeta">${akt ? `<span style="color:#ffc107;">${akt}&nbsp;${t('root_active_badge')}</span>` : ''}
                    <span>${t('ra_sessions_n', {n: g.rows.length})}</span>${_raBy !== 'server' ? `<span>${t('ra_servers_n', {n: stroje})}</span>` : ''}</span>
            </div>
            <div class="ra-rows">${g.rows.map(r => _raRadek(r, _raBy !== 'server')).join('')}</div>
        </div>`;
    }).join('');
}

function _raToggle(head) {
    const g = head.parentElement;
    g.classList.toggle('zavreno');
    if (g.classList.contains('zavreno')) _raZavrene.add(g.dataset.gk); else _raZavrene.delete(g.dataset.gk);
}

function _raCsv(rows, jmeno) {
    const cols = ['server', 'tty', 'ip', 'ptr', 'ip_type', 'vpn_user', 'jump', 'auth', 'key_type', 'key_fp', 'key_owner',
                  'connected_at', 'disconnected_at', 'active', 'duration'];
    const out = [cols.join(',')].concat(rows.map(r => {
        const i = r.ip_info || {};
        return [r.server, r.tty, r.ip, i.ptr, i.type, i.vpn_user, r.jump, r.auth_method, r.key_type, r.key_fp, r.key_owner,
                r.connected_at, r.disconnected_at, r.is_active ? '1' : '0', _fmtDuration(r.connected_at, r.disconnected_at)]
            .map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',');
    }));
    const a = Object.assign(document.createElement('a'),
        {href: URL.createObjectURL(new Blob([out.join('\n')], {type: 'text/csv'})), download: jmeno});
    a.click(); URL.revokeObjectURL(a.href);
}

function exportRootAuditCSV() { if (_rootAuditData.length) _raCsv(_rootAuditData, 'root_audit.csv'); }

// ── Pod-okno: cela historie s filtry a strankovanim ─────────────────────────
let _rhOffset = 0, _rhTotal = 0;
const _RH_LIMIT = 50;

function openRootHistory() {
    document.getElementById('root-history-modal').style.display = 'flex';
    _rhNacti(0);
}
function closeRootHistory() { document.getElementById('root-history-modal').style.display = 'none'; }

function _rhParams() {
    const p = new URLSearchParams();
    [['server', 'rh-server'], ['ip', 'rh-ip'], ['osoba', 'rh-osoba'], ['od', 'rh-od'], ['do', 'rh-do'], ['q', 'rh-q']]
        .forEach(([k, id]) => { const v = document.getElementById(id).value.trim(); if (v) p.set(k, v); });
    if (document.getElementById('rh-aktivni').checked) p.set('aktivni', '1');
    if (document.getElementById('rh-externi').checked) p.set('externi', '1');
    return p;
}

async function _rhNacti(offset) {
    const el = document.getElementById('rh-list');
    el.innerHTML = '<div class="ra-empty"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    const p = _rhParams(); p.set('limit', _RH_LIMIT); p.set('offset', offset);
    try {
        const r = await fetch('/api/root_audit/history?' + p.toString());
        if (!r.ok) throw new Error(r.status);
        const d = await r.json();
        _rhOffset = d.offset; _rhTotal = d.total;
        el.innerHTML = d.rows.length
            ? `<div class="ra-group"><div class="ra-rows" style="border-top:none;">${d.rows.map(x => _raRadek(x, true)).join('')}</div></div>`
            : `<div class="ra-empty">${t('no_root_sessions')}</div>`;
        document.getElementById('rh-info').textContent = d.total
            ? t('ra_page', {od: d.offset + 1, do: Math.min(d.offset + d.rows.length, d.total), total: d.total}) : '';
        document.getElementById('rh-prev').disabled = d.offset <= 0;
        document.getElementById('rh-next').disabled = d.offset + d.rows.length >= d.total;
    } catch (e) {
        el.innerHTML = `<div class="ra-empty" style="color:var(--error);">${t('load_error')}</div>`;
    }
}

function _rhStrana(smer) { _rhNacti(Math.max(0, _rhOffset + smer * _RH_LIMIT)); }

async function _rhExport() {
    const p = _rhParams(); p.set('limit', 500);
    let vse = [];
    for (let off = 0; ; off += 500) {
        p.set('offset', off);
        const d = await (await fetch('/api/root_audit/history?' + p.toString())).json();
        vse = vse.concat(d.rows || []);
        if (!d.rows || !d.rows.length || vse.length >= d.total) break;
    }
    _raCsv(vse, 'root_audit_historie.csv');
}

function closeRootAudit() {
    const modal = document.getElementById('root-audit-modal');
    if (modal) modal.style.display = 'none';
}

function closeRootAuditOutside(event) {
    const modal = document.getElementById('root-audit-modal');
    if (event.target === modal) {
        closeRootAudit();
    }
}


// ── Issue Dependencies Modal ──────────────────────────────────────────────
let _depCurrentKey = null;

function _openDependsModal(kb64) {
    _depCurrentKey = kb64;
    const modal = document.getElementById('depends-modal');
    if (!modal) return;
    document.getElementById('depends-current').innerHTML = `<span style="color:var(--text-muted);font-size:0.85em;">${t('loading')}</span>`;
    document.getElementById('depends-blocked-by').innerHTML = '';
    document.getElementById('depends-add-msg').textContent = '';
    document.getElementById('depends-add-input').value = '';
    modal.style.display = 'flex';

    const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
    document.getElementById('depends-add-section').style.display = isAdmin ? 'block' : 'none';

    fetch(`/api/issues/${kb64}/depends`)
        .then(r => r.json())
        .then(data => {
            const deps = data.depends_on || [];
            let html = `<div style="font-size:0.85em; color:var(--text-muted); margin-bottom:6px; font-weight:600;">${t('md_depends_on', {n: deps.length})}</div>`;
            if (!deps.length) {
                html += `<div style="font-size:0.85em; color:var(--text-muted);">${t('md_no_deps')}</div>`;
            } else {
                html += deps.map(d => `
                    <div style="display:flex; align-items:center; justify-content:space-between; padding:6px 10px; background:rgba(253,126,20,.08); border:1px solid rgba(253,126,20,.25); border-radius:6px; margin-bottom:4px;">
                        <div>
                            <span style="font-size:0.88em; color:var(--text-main); font-weight:600;">${_escape(d.host || '?')}</span>
                            <span style="font-size:0.8em; color:var(--text-muted); margin-left:8px;">${_escape((d.last_line||'').substring(0,60))}</span>
                            <span style="font-size:0.75em; background:${d.status==='resolved'?'rgba(40,167,69,.2)':'rgba(220,53,69,.2)'}; color:${d.status==='resolved'?'#28a745':'#dc3545'}; border-radius:8px; padding:1px 6px; margin-left:6px;">${d.status||'?'}</span>
                        </div>
                        ${isAdmin ? `<button onclick="_depRemove('${d.key_b64}')" style="background:none; border:none; color:var(--error); cursor:pointer; font-size:1em; padding:2px 6px;" title="${t('md_remove')}"><i class="fa-solid fa-xmark"></i></button>` : ''}
                    </div>`).join('');
            }
            document.getElementById('depends-current').innerHTML = html;
        })
        .catch(() => {
            document.getElementById('depends-current').innerHTML = `<span style="color:var(--error);">${t('load_error')}</span>`;
        });

    fetch(`/api/issues/${kb64}/blocked_by`)
        .then(r => r.json())
        .then(data => {
            const bl = data.blocked_by || [];
            if (!bl.length) { document.getElementById('depends-blocked-by').innerHTML = ''; return; }
            let html = `<div style="font-size:0.85em; color:var(--text-muted); margin-bottom:6px; font-weight:600;">${t('md_blocks', {n: bl.length})}</div>`;
            html += bl.map(d => `
                <div style="padding:6px 10px; background:rgba(220,53,69,.07); border:1px solid rgba(220,53,69,.2); border-radius:6px; margin-bottom:4px; font-size:0.85em;">
                    <b>${_escape(d.host||'?')}</b>: <span style="color:var(--text-muted);">${_escape((d.last_line||'').substring(0,60))}</span>
                </div>`).join('');
            document.getElementById('depends-blocked-by').innerHTML = html;
        })
        .catch(() => {});
}

function closeDependsModal() {
    const modal = document.getElementById('depends-modal');
    if (modal) modal.style.display = 'none';
    _depCurrentKey = null;
}

function _depAdd() {
    const inp = document.getElementById('depends-add-input');
    const msg = document.getElementById('depends-add-msg');
    const val = (inp.value || '').trim();
    if (!val || !_depCurrentKey) return;
    msg.textContent = t('md_adding');
    msg.style.color = 'var(--text-muted)';
    fetch(`/api/issues/${_depCurrentKey}/depends`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({depends_on_key: val})
    }).then(r => r.json()).then(data => {
        if (data.status === 'ok') {
            msg.textContent = t('comments_added');
            msg.style.color = 'var(--success, #28a745)';
            inp.value = '';
            _openDependsModal(_depCurrentKey);
        } else {
            msg.textContent = data.error || t('md_error');
            msg.style.color = 'var(--error)';
        }
    }).catch(() => { msg.textContent = t('settings_network_error'); msg.style.color = 'var(--error)'; });
}

function _depRemove(depKeyB64) {
    if (!_depCurrentKey) return;
    fetch(`/api/issues/${_depCurrentKey}/depends`, {
        method: 'DELETE',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({depends_on_key: depKeyB64})
    }).then(r => r.json()).then(data => {
        if (data.status === 'ok') _openDependsModal(_depCurrentKey);
    }).catch(() => {});
}

// Toasty: showToast/_showToast jsou v script-base.js.

// ── False Positive (057) ──────────────────────────────────────────────────
async function _markFalsePositive(kb64) {
    if (!confirm(t('md_confirm_fp'))) return;
    try {
        const r = await fetch(`/api/issues/${kb64}/false_positive`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({})});
        const d = await r.json();
        if (d.status === 'ok') {
            _showToast(t('md_fp_added', {plugin: d.plugin, pattern: (d.msg_pattern||'').substring(0,50)}), 'success');
        } else {
            _showToast(d.error || t('md_error'), 'error');
        }
    } catch(e) { _showToast(t('settings_network_error'), 'error'); }
}

async function _fpLoadList() {
    const el = document.getElementById('fp-list-body');
    if (!el) return;
    el.innerHTML = '<div style="color:var(--text-muted);font-size:.83em;padding:10px;"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('loading') + '</div>';
    try {
        const r = await fetch('/api/false_positives');
        const d = await r.json();
        const patterns = d.patterns || [];
        if (!patterns.length) { el.innerHTML = `<div style="color:var(--text-muted);font-size:.83em;padding:10px;">${t('md_no_fp')}</div>`; return; }
        el.innerHTML = patterns.map(p => `
            <div style="display:flex; align-items:flex-start; gap:8px; padding:7px 10px; border-bottom:1px solid rgba(255,255,255,.04); font-size:.83em;">
                <div style="flex:1; min-width:0;">
                    <div><span style="background:rgba(253,126,20,.15); color:#fd7e14; border-radius:3px; padding:1px 5px; font-size:.85em;">${_escape(p.plugin_name)}</span>
                    <span style="color:var(--text-muted); font-size:.8em; margin-left:6px;">host: <code>${_escape(p.host_pattern)}</code></span>
                    <span style="color:var(--text-muted); font-size:.75em; margin-left:8px;">${t('md_suppressed_n', {n: p.hit_count})}</span></div>
                    <div style="color:var(--text-muted); font-size:.8em; margin-top:2px; word-break:break-all;"><code>${_escape((p.msg_pattern||'').substring(0,100))}</code></div>
                    <div style="color:#555; font-size:.75em; margin-top:2px;">${p.created_by} • ${(p.created_at||'').substring(0,16)}</div>
                </div>
                <button onclick="_fpDelete(${p.id})" style="background:none;border:none;color:var(--error);cursor:pointer;font-size:1em;padding:4px;" title="${t('delete_btn')}"><i class="fa-solid fa-trash"></i></button>
            </div>`).join('');
    } catch(e) { el.innerHTML = `<div style="color:var(--error);font-size:.83em;padding:10px;">${t('md_error_detail', {msg: e})}</div>`; }
}

async function _fpDelete(id) {
    if (!confirm(t('md_confirm_delete_fp'))) return;
    await fetch(`/api/false_positives/${id}`, {method: 'DELETE'});
    _fpLoadList();
}

// ── Similar Incidents (059) ───────────────────────────────────────────────
async function _openSimilarModal(kb64) {
    let modal = document.getElementById('similar-modal');
    if (!modal) return;
    modal.style.display = 'flex';
    const body = document.getElementById('similar-body');
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('md_finding_similar') + '</div>';
    try {
        const r = await fetch(`/api/issues/${kb64}/similar`);
        const d = await r.json();
        const items = d.similar || [];
        if (!items.length) {
            body.innerHTML = `<div style="color:var(--text-muted);padding:16px;font-size:.87em;">${t('md_no_similar')}</div>`;
            return;
        }
        body.innerHTML = items.map(s => `
            <div style="padding:8px 12px; border-bottom:1px solid rgba(255,255,255,.05); display:flex; align-items:flex-start; gap:10px;">
                <div style="flex-shrink:0; width:42px; text-align:center; padding-top:2px;">
                    <div style="font-size:1em; font-weight:700; color:${s.similarity>0.6?'var(--accent)':s.similarity>0.4?'#fd7e14':'var(--text-muted)'};">${Math.round(s.similarity*100)}%</div>
                    <div style="font-size:.65em; color:var(--text-muted);">${t('md_match_lc')}</div>
                </div>
                <div style="flex:1; min-width:0;">
                    <div style="font-size:.85em;"><b>${_escape(s.host||'?')}</b> <span style="color:var(--text-muted);font-size:.85em;">${_escape(s.plugin_name||'')}</span></div>
                    <div style="font-size:.8em; color:var(--text-muted); word-break:break-word;">${_escape(s.last_line||'')}</div>
                    <div style="font-size:.72em; color:#555; margin-top:2px;">${t('md_resolved_at', {ts: (s.resolved_at||'').substring(0,16)})}</div>
                </div>
            </div>`).join('');
    } catch(e) {
        body.innerHTML = `<div style="color:var(--error);padding:12px;">${t('md_error_detail', {msg: e})}</div>`;
    }
}

function _closeSimilarModal() {
    const m = document.getElementById('similar-modal');
    if (m) m.style.display = 'none';
}

// ---- Notify Settings Modal ----
// Notifikace jsou per uzivatel — zvonek otevre "Moje notifikace".
// (Driv tu byly globalni prepinace kanalu: kdo je prepnul, prepnul je vsem.)
function openNotifySettingsModal() {
    openNotificationsModal('me');
}

function closeNotifySettingsModal() {
    const m = document.getElementById('notify-settings-modal');
    if (m) m.style.display = 'none';
}

async function _syncChannelNotifyBtn(channel) {
    const btn = document.getElementById('channel-notify-btn');
    if (!btn || !channel) return;
    try {
        const r = await fetch('/api/me/notify');
        if (!r.ok) { btn.style.display = 'none'; return; }
        const d = await r.json();
        const kat = ['security', 'root', 'agent'].includes(channel) ? channel : 'infra';
        const on = (d.categories || []).includes(kat) && (d.ha_on || d.email_on);
        btn.title = on ? t('mynotify_bell_on') : t('mynotify_bell_off');
        btn.style.color = on ? 'var(--accent)' : 'var(--text-muted)';
        btn.style.borderColor = on ? 'var(--accent)' : 'var(--border)';
        btn.innerHTML = `<i class="fa-solid ${on ? 'fa-bell' : 'fa-bell-slash'}"></i>`;
    } catch(e) { /* ignore */ }
}

function _loadNotifySettingsBody() { openNotificationsModal('me'); }

async function _actionAddToAllowed(actionId, autoExec) {
    const a = _actionCache[actionId];
    if (!a) { _uiAlert(t('md_action_not_cached')); return; }
    const cmd = a.command || '';
    if (!cmd) { _uiAlert(t('md_action_no_cmd')); return; }
    const confirmed = confirm(`${autoExec ? t('md_auto_exec_warn') + '\n\n' : ''}${t('md_add_to_allowed_confirm')}\n${cmd}`);
    if (!confirmed) return;
    const desc = prompt(t('md_rule_desc'), `${a.reason ? a.reason.slice(0,60) : t('md_allowed_from_ai')}`);
    if (desc === null) return;
    try {
        const r = await fetch('/api/v1/allowed-commands', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({
                pattern: cmd, description: desc,
                auto_execute: autoExec, risk_max: autoExec ? Math.min(a.risk_score || 30, 50) : 100,
                note: `Action ID ${actionId} | node: ${a.node}`
            })
        });
        const d = await r.json();
        if (d.status === 'ok') { _uiAlert(t('md_rule_added')); }
        else _uiAlert(t('md_error_detail', {msg: d.reply || d.message || '?'}));
    } catch(e) { _uiAlert(t('md_error_detail', {msg: e})); }
}

// --- Remediation Plan (žebřík zásahů) ----------------------------------------
async function _openRemediationPlan(kb64) {
    const modal = document.getElementById('remediation-modal');
    if (!modal) return;
    modal.style.display = 'flex';
    const body = document.getElementById('remediation-body');
    body.innerHTML = '<div style="text-align:center;padding:24px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>';
    try {
        const r = await fetch(`/api/issues/${kb64}/remediation_plan`, {method:'POST', headers:{'Content-Type':'application/json'}});
        if (!r.ok) { body.innerHTML = `<div style="color:var(--error);padding:20px;">HTTP ${r.status}</div>`; return; }
        const d = await r.json();
        const ladder = d.ladder || [];
        const next = d.next_step;
        let html = '';
        if (next) {
            html += `<div style="background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.3);border-radius:6px;padding:10px 14px;margin-bottom:14px;">
                <div style="font-weight:600;color:#10b981;margin-bottom:4px;"><i class="fa-solid fa-arrow-right"></i> ${t('md_next_step')}</div>
                <code style="font-size:.85em;">${_escape(next.command || '')}</code>
                <div style="font-size:.82em;color:var(--text-muted);margin-top:4px;">${_escape(next.desc || '')}</div>
            </div>`;
        }
        if (ladder.length) {
            html += '<div style="font-size:.82em;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);margin-bottom:6px;">' + t('md_ladder') + '</div>';
            ladder.forEach(s => {
                const ro = s.readonly ? '<span style="color:var(--success);font-size:.7em;margin-left:6px;">read-only</span>' : '';
                const isNext = next && s.command === next.command;
                const bg = isNext ? 'rgba(16,185,129,.08)' : 'transparent';
                html += `<div style="display:flex;gap:10px;padding:6px 8px;border-bottom:1px solid rgba(255,255,255,.04);background:${bg};border-radius:3px;">
                    <span style="color:var(--accent);font-weight:700;min-width:22px;">${s.level}.</span>
                    <div><code style="font-size:.83em;">${_escape(s.command || '')}</code>${ro}
                        <div style="font-size:.8em;color:var(--text-muted);margin-top:2px;">${_escape(s.desc || '')}</div>
                    </div>
                </div>`;
            });
        }
        if (!ladder.length && !next) html = `<div style="color:var(--text-muted);text-align:center;padding:20px;">${t('md_no_steps')}</div>`;
        body.innerHTML = html;
    } catch(e) {
        body.innerHTML = `<div style="color:var(--error);padding:20px;">${_escape(e.message)}</div>`;
    }
}

// --- RT (Request Tracker) integration ----------------------------------------
const _rtTicketMap = {};

function _rtCommentToggle(kb64, ticketId) {
    _rtTicketMap[kb64] = ticketId;
    const el = document.getElementById('rtc-' + kb64);
    if (!el) return;
    el.style.display = el.style.display === 'none' ? 'block' : 'none';
    if (el.style.display === 'block') {
        const inp = document.getElementById('rtc-inp-' + kb64);
        if (inp) inp.focus();
    }
}

async function _rtCommentSubmit(kb64) {
    const ticketId = _rtTicketMap[kb64];
    const inp = document.getElementById('rtc-inp-' + kb64);
    const msg = document.getElementById('rtc-msg-' + kb64);
    if (!inp || !ticketId) return;
    const text = inp.value.trim();
    if (!text) { if (msg) msg.innerHTML = '<span style="color:var(--error)">' + t('md_empty_comment') + '</span>'; return; }
    if (msg) msg.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const r = await fetch('/api/rt/comment', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ticket_id: ticketId, text: text})
        });
        const d = await r.json();
        if (d.ok) {
            if (msg) msg.innerHTML = '<span style="color:var(--success)">' + t('md_rt_comment_sent', {id: ticketId}) + '</span>';
            inp.value = '';
        } else {
            if (msg) msg.innerHTML = '<span style="color:var(--error)">' + (d.error || t('md_error')) + '</span>';
        }
    } catch(e) {
        if (msg) msg.innerHTML = '<span style="color:var(--error)">' + t('md_network_error_detail', {msg: e}) + '</span>';
    }
}

let _rtActiveQueue = 'all';

function _rtFilterQueue(queue, btn) {
    _rtActiveQueue = queue;
    _rtApplyFilter();
}

function _rtApplyFilter() {
    const queue = _rtActiveQueue;
    document.querySelectorAll('.rt-q-tab').forEach(b => {
        const bq = b.dataset.rtQueue;
        if (bq === queue) {
            b.style.background = queue === 'all' ? 'var(--accent)' : b.style.borderColor;
            b.style.color = '#fff';
            b.classList.add('active');
        } else {
            b.style.background = 'rgba(255,255,255,.05)';
            b.style.color = b.style.borderColor || 'var(--text-muted)';
            b.classList.remove('active');
        }
    });
    document.querySelectorAll('.rt-queue-group').forEach(g => {
        if (queue === 'all') { g.style.display = ''; }
        else { g.style.display = g.dataset.rtQueue === queue ? '' : 'none'; }
    });
}

async function _rtTake(kb64, ticketId) {
    if (!confirm(t('md_rt_confirm_take', {id: ticketId}))) return;
    try {
        const r = await fetch('/api/rt/take', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ticket_id: ticketId})
        });
        const d = await r.json();
        if (d.ok) {
            _showToast(d.message || t('md_rt_taken'), 'success');
            setTimeout(() => refreshModalIssuesContent(false), 1500);
        } else {
            _showToast(d.error || t('md_error'), 'error');
        }
    } catch(e) { _showToast(t('md_network_error_detail', {msg: e}), 'error'); }
}

async function _rtStatus(kb64, ticketId, newStatus) {
    if (!newStatus) return;
    if (!confirm(t('md_rt_confirm_status', {id: ticketId, status: newStatus}))) return;
    try {
        const r = await fetch('/api/rt/status', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ticket_id: ticketId, status: newStatus})
        });
        const d = await r.json();
        if (d.ok) {
            _showToast(d.message || t('md_rt_status_changed'), 'success');
            setTimeout(() => refreshModalIssuesContent(false), 1500);
        } else {
            _showToast(d.error || t('md_error'), 'error');
        }
    } catch(e) { _showToast(t('md_network_error_detail', {msg: e}), 'error'); }
}

// --- AI UŽIVATELÉ: zachycená AI sezení z agentů -----------------------------
let _aiSessionsData = [];
// Zavrene/otevrene skupiny prezijou refresh i prekresleni pri filtrovani.
const _aiOpenState = new Map();

const _AI_CAT = {
    cli:     {icon: 'fa-robot',          color: 'var(--accent)', label: 'CLI agent'},
    runtime: {icon: 'fa-microchip',      color: '#a78bfa',       label: 'LLM runtime'},
    mcp:     {icon: 'fa-plug',           color: '#38bdf8',       label: 'MCP server'},
    api:     {icon: 'fa-globe',          color: '#fbbf24',       get label() { return t('md_ai_api_conn'); }},
};

function openAiSessions() {
    const modal = document.getElementById('ai-sessions-modal');
    if (modal) modal.style.display = 'flex';
    const body = document.getElementById('ai-sessions-body');
    if (!_aiSessionsData.length && body) {
        body.innerHTML = `<div style="padding:30px; text-align:center; color:#666;"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    }
    fetch('/api/ai_sessions')
        .then(r => r.json())
        .then(data => { _aiSessionsData = data || []; _renderAiSessions(); })
        .catch(() => {
            if (body) body.innerHTML = `<div style="padding:20px; text-align:center; color:var(--error);"><i class="fa-solid fa-circle-exclamation"></i> ${t('load_error')}</div>`;
        });
}

function closeAiSessions() {
    const m = document.getElementById('ai-sessions-modal');
    if (m) m.style.display = 'none';
}

function closeAiSessionsOutside(e) {
    if (e.target === document.getElementById('ai-sessions-modal')) closeAiSessions();
}

function _aiDuration(row) {
    const from = Date.parse(row.started_at || row.first_seen || '');
    if (!from) return '—';
    const to = row.is_active ? Date.now() : Date.parse(row.ended_at || row.last_seen || '') || Date.now();
    const sec = Math.max(0, Math.round((to - from) / 1000));
    if (sec < 3600) return `${Math.floor(sec / 60)} min`;
    if (sec < 86400) return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
    return `${Math.floor(sec / 86400)} d ${Math.floor((sec % 86400) / 3600)} h`;
}

function _aiWhen(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return isNaN(d) ? '—' : d.toLocaleString();
}

function _renderAiSessions() {
    const tilesEl = document.getElementById('ai-sessions-tiles');
    const bodyEl  = document.getElementById('ai-sessions-body');
    const emptyEl = document.getElementById('ai-sessions-empty');
    const statsEl = document.getElementById('ai-sessions-stats');
    if (!bodyEl) return;

    const activeOnly = document.getElementById('ai-active-only')?.checked || false;
    const q = (document.getElementById('ai-sessions-filter')?.value || '').trim().toLowerCase();

    let data = _aiSessionsData;
    if (activeOnly) data = data.filter(r => r.is_active);
    if (q) data = data.filter(r => [r.user, r.tool, r.host, r.model, r.cwd, r.cmdline, r.cluster]
        .some(v => (v || '').toLowerCase().includes(q)));

    const activeTotal = _aiSessionsData.filter(r => r.is_active).length;
    if (statsEl) statsEl.textContent = t('ai_sessions_stats', {active: activeTotal, total: _aiSessionsData.length});

    // Dlaždice podle technologie — rychlý přehled, čeho je kolik.
    const byTool = new Map();
    _aiSessionsData.forEach(r => {
        const k = r.tool || '—';
        if (!byTool.has(k)) byTool.set(k, {total: 0, active: 0, category: r.category});
        const e = byTool.get(k);
        e.total++;
        if (r.is_active) e.active++;
    });
    if (tilesEl) {
        tilesEl.innerHTML = [...byTool.entries()]
            .sort((a, b) => (b[1].active - a[1].active) || (b[1].total - a[1].total))
            .map(([tool, e]) => {
                const c = _AI_CAT[e.category] || _AI_CAT.cli;
                return `<div onclick="_aiFilterTo('${encodeURIComponent(tool)}')" title="${_escape(c.label)}" style="cursor:pointer; background:var(--card-bg); border:1px solid var(--border); border-left:3px solid ${c.color}; border-radius:4px; padding:7px 12px; min-width:130px;">
                    <div style="font-size:.78em; color:var(--text-muted); display:flex; align-items:center; gap:6px;"><i class="fa-solid ${c.icon}" style="color:${c.color};"></i>${_escape(tool)}</div>
                    <div style="font-size:1.25em; font-weight:bold; color:var(--text-main);">${e.active}<span style="font-size:.55em; font-weight:normal; color:var(--text-muted);"> / ${e.total}</span></div>
                </div>`;
            }).join('') || `<span style="font-size:.8em; color:var(--text-muted);">${t('ai_sessions_none')}</span>`;
    }

    if (!data.length) {
        bodyEl.innerHTML = '';
        if (emptyEl) emptyEl.style.display = 'block';
        return;
    }
    if (emptyEl) emptyEl.style.display = 'none';

    // Tri skladaci urovne: technologie -> agent (stroj) -> uzivatel -> sezeni.
    // Pri stovkach sezeni je plochy seznam necitelny; stav skupin prezije
    // refresh pres data-group-key, stejne jako u issues modalu.
    const nest = new Map();
    data.forEach(r => {
        const tool = r.tool || '—', host = r.host || '—', user = r.user || '?';
        if (!nest.has(tool)) nest.set(tool, new Map());
        const hosts = nest.get(tool);
        if (!hosts.has(host)) hosts.set(host, new Map());
        const users = hosts.get(host);
        if (!users.has(user)) users.set(user, []);
        users.get(user).push(r);
    });

    const act = rows => rows.filter(r => r.is_active).length;
    const flat = m => [...m.values()].flatMap(v => v instanceof Map ? flat(v) : v);
    // Co rozbalit: pri malem poctu vse, jinak jen prvni uroven.
    const bigView = data.length > 50;

    const _count = (rows) => `<span style="font-weight:normal; font-size:.78em; color:var(--text-muted);">${rows.length}×${act(rows) ? ` · <span style="color:var(--success);">${act(rows)} ${t('ai_running')}</span>` : ''}</span>`;

    const sessionHtml = (r, color) => {
        const dot = r.is_active
            ? `<span style="color:var(--success);"><i class="fa-solid fa-circle" style="font-size:.5em; vertical-align:middle;"></i> ${t('ai_running')}</span>`
            : `<span style="color:var(--text-muted);"><i class="fa-regular fa-circle" style="font-size:.5em; vertical-align:middle;"></i> ${t('ai_ended')}</span>`;
        const when = r.is_active
            ? `${t('ai_started')} ${_aiWhen(r.started_at)}`
            : `${_aiWhen(r.started_at)} → ${_aiWhen(r.ended_at || r.last_seen)}`;
        const meta = [
            r.model ? `<code style="color:var(--accent); font-size:.9em;">${_escape(r.model)}</code>` : '',
            r.remote ? `<span style="color:#fbbf24;">→ ${_escape(r.remote)}</span>` : '',
        ].filter(Boolean).join(' · ');
        return `<div style="padding:7px 14px 7px 42px; border-top:1px solid var(--border); ${r.is_active ? '' : 'opacity:.62;'}">
            <div style="display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap; align-items:baseline;">
                <div style="font-size:.84em;">${meta || '<span style="color:var(--text-muted);">—</span>'}</div>
                <div style="font-size:.76em; display:flex; gap:10px; align-items:baseline; flex-shrink:0;">
                    ${dot}
                    <span style="color:var(--text-muted);" title="${_escape(when)}">${_aiDuration(r)}</span>
                    <span style="color:var(--text-muted); font-family:monospace;">PID ${_escape(String(r.pid ?? '?'))}</span>
                </div>
            </div>
            <div style="font-size:.75em; color:var(--text-muted); margin-top:3px;">${_escape(when)}</div>
            ${r.cwd ? `<div style="font-size:.77em; color:var(--text-muted); margin-top:2px;"><i class="fa-solid fa-folder" style="opacity:.6; margin-right:4px;"></i><span style="font-family:monospace;">${_escape(r.cwd)}</span></div>` : ''}
            ${r.cmdline ? `<div style="font-size:.75em; font-family:monospace; margin-top:4px; background:var(--bg); border-left:2px solid ${color}; padding:4px 8px; border-radius:0 3px 3px 0; word-break:break-all; white-space:pre-wrap;">${_escape(r.cmdline)}</div>` : ''}
        </div>`;
    };

    bodyEl.innerHTML = [...nest.entries()]
        .map(([tool, hosts]) => [tool, hosts, flat(hosts)])
        .sort((a, b) => (act(b[2]) - act(a[2])) || (b[2].length - a[2].length))
        .map(([tool, hosts, toolRows]) => {
            const c = _AI_CAT[toolRows[0].category] || _AI_CAT.cli;
            const hostsHtml = [...hosts.entries()]
                .map(([host, users]) => [host, users, flat(users)])
                .sort((a, b) => (act(b[2]) - act(a[2])) || (b[2].length - a[2].length))
                .map(([host, users, hostRows]) => {
                    const usersHtml = [...users.entries()]
                        .sort((a, b) => (act(b[1]) - act(a[1])) || (b[1].length - a[1].length))
                        .map(([user, rows]) => `
                            <details data-group-key="ai|${_escape(tool)}|${_escape(host)}|${_escape(user)}" ${(!bigView && rows.length <= 5) ? 'open' : ''}>
                                <summary style="cursor:pointer; padding:5px 14px 5px 30px; font-size:.84em; border-top:1px solid var(--border); display:flex; align-items:center; gap:7px;">
                                    <i class="fa-solid fa-user" style="color:var(--text-muted); font-size:.85em;"></i>
                                    <b style="color:var(--text-main);">${_escape(user)}</b> ${_count(rows)}
                                </summary>
                                ${rows.map(r => sessionHtml(r, c.color)).join('')}
                            </details>`).join('');
                    return `
                        <details data-group-key="ai|${_escape(tool)}|${_escape(host)}" ${bigView ? '' : 'open'}>
                            <summary style="cursor:pointer; padding:6px 14px 6px 22px; font-size:.86em; border-top:1px solid var(--border); background:rgba(255,255,255,0.015); display:flex; align-items:center; gap:7px;">
                                <i class="fa-solid fa-server" style="color:var(--text-muted); font-size:.85em;"></i>
                                <b style="color:var(--text-main);">${_escape(host)}</b> ${_count(hostRows)}
                            </summary>
                            ${usersHtml}
                        </details>`;
                }).join('');
            return `
                <details data-group-key="ai|${_escape(tool)}" open>
                    <summary style="cursor:pointer; background:rgba(255,255,255,0.04); border-top:2px solid var(--border); padding:8px 14px; font-weight:bold; letter-spacing:.4px; display:flex; align-items:center; gap:8px;">
                        <i class="fa-solid ${c.icon}" style="color:${c.color};"></i>${_escape(tool)}
                        <span style="font-weight:normal; font-size:.78em; color:var(--text-muted);">${_escape(c.label)}</span>
                        ${_count(toolRows)}
                    </summary>
                    ${hostsHtml}
                </details>`;
        }).join('');

    // Stav skupin z predchoziho vykresleni (refresh nesmi rozbalit, co clovek zavrel)
    if (_aiOpenState.size) {
        bodyEl.querySelectorAll('details[data-group-key]').forEach(d => {
            const st = _aiOpenState.get(d.dataset.groupKey);
            if (st !== undefined) d.open = st;
        });
    }
    bodyEl.querySelectorAll('details[data-group-key]').forEach(d => {
        d.addEventListener('toggle', () => _aiOpenState.set(d.dataset.groupKey, d.open));
    });
}

function _aiToggleAll(open) {
    const body = document.getElementById('ai-sessions-body');
    if (!body) return;
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        d.open = open;
        _aiOpenState.set(d.dataset.groupKey, open);
    });
}

function _aiFilterTo(encodedTool) {
    const tool = decodeURIComponent(encodedTool);
    const f = document.getElementById('ai-sessions-filter');
    if (f) { f.value = f.value === tool ? '' : tool; _renderAiSessions(); }
}

function exportAiSessionsCSV() {
    const cols = ['host', 'cluster', 'user', 'tool', 'category', 'model', 'pid',
                  'cwd', 'remote', 'started_at', 'ended_at', 'last_seen', 'is_active', 'cmdline'];
    const esc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [cols.join(','), ..._aiSessionsData.map(r => cols.map(c => esc(r[c])).join(','))];
    const url = URL.createObjectURL(new Blob([lines.join('\n')], {type: 'text/csv;charset=utf-8;'}));
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai_sessions_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
}

// ── Audit a forenzní analýza ────────────────────────────────────────────────
//
// Čtyři pohledy nad jedním modalem. Časy se formátují přes fmtTs(), NE
// řezáním ISO řetězce — to by zobrazilo UTC jako místní čas.
//
// Živá obnova je pomalejší než u ostatních modalů záměrně: osa se skládá
// z pěti zdrojů a čte se k tomu logový soubor, takže obnova každé tři
// sekundy by byla plýtvání bez užitku.

const _FORENSIC_VIEWS = ['timeline', 'seclog', 'ar', 'search'];
const _FORENSICS_REFRESH_MS = 15000;

const _FORENSIC_ICONS = {
    root: 'fa-user-shield', issues: 'fa-triangle-exclamation',
    actions: 'fa-play', logins: 'fa-right-to-bracket', ai: 'fa-robot',
    seclog: 'fa-shield-halved',
};

// Které ovládací prvky mají v kterém pohledu smysl. Prvky, které na
// zobrazená data nemají vliv, se schovávají — jinak uživatel hýbe filtrem,
// který nic nedělá.
const _FORENSIC_CONTROLS = {
    timeline: ['host', 'hours', 'filter', 'flat', 'expand'],
    seclog:   ['host', 'filter'],
    ar:       ['host'],
    search:   ['query'],
};

let _forensicsView = 'timeline';
let _forensicsData = { events: [], seclog: { events: [], exists: false, total_lines: 0 } };
let _forensicsAR = { items: [], exists: false };
let _forensicsSearch = { term: '', sources: {}, total: 0 };
const _forensicsOpenState = new Map();

let _forensicsInterval = null;
let _forensicsPaused = false;
let _forensicsLastLoad = null;
let _forensicsLoading = false;

// ── Otevření, zavření, živá obnova ─────────────────────────────────────────

function openForensics() {
    const modal = document.getElementById('forensics-modal');
    if (modal) modal.style.display = 'flex';
    forensicsTab(_forensicsView);
    loadForensics();
    _forensicsStartLive();
}

function closeForensics() {
    const m = document.getElementById('forensics-modal');
    if (m) m.style.display = 'none';
    // Bez zastavení by se dotazovalo dál i po zavření modalu.
    _forensicsStopLive();
}

function closeForensicsOutside(e) {
    if (e.target === document.getElementById('forensics-modal')) closeForensics();
}

function _forensicsStartLive() {
    _forensicsStopLive();            // nikdy nenechat běžet dva intervaly
    if (_forensicsPaused) { _forensicsRenderLive(); return; }
    _forensicsInterval = setInterval(() => {
        const m = document.getElementById('forensics-modal');
        if (!m || m.style.display === 'none') { _forensicsStopLive(); return; }
        loadForensics(true);
    }, _FORENSICS_REFRESH_MS);
    _forensicsRenderLive();
}

function _forensicsStopLive() {
    if (_forensicsInterval) { clearInterval(_forensicsInterval); _forensicsInterval = null; }
}

function toggleForensicsLive() {
    _forensicsPaused = !_forensicsPaused;
    if (_forensicsPaused) _forensicsStopLive(); else _forensicsStartLive();
    _forensicsRenderLive();
}

function _forensicsRenderLive() {
    const el = document.getElementById('forensics-live');
    if (!el) return;
    if (_forensicsPaused) {
        el.innerHTML = `<i class="fa-solid fa-circle-pause"></i> <span>${t('md_fx_paused')}</span>`;
        el.style.color = 'var(--warning, #f0ad4e)';
        el.title = t('md_fx_paused_title');
        return;
    }
    const kdy = _forensicsLastLoad ? fmtTs(_forensicsLastLoad) : '—';
    el.style.color = 'var(--text-muted)';
    el.innerHTML = `<i class="fa-solid fa-circle" style="font-size:.55em; vertical-align:middle;`
                 + `color:${_forensicsLoading ? 'var(--accent)' : 'var(--success, #4caf50)'};"></i>`
                 + ` <span>${t('md_fx_live', {when: _escape(kdy)})}</span>`;
    el.title = t('md_fx_live_title', {s: Math.round(_FORENSICS_REFRESH_MS / 1000), when: kdy});
}

// ── Přepínání pohledů ──────────────────────────────────────────────────────

function forensicsTab(which) {
    _forensicsView = _FORENSIC_VIEWS.includes(which) ? which : 'timeline';
    _FORENSIC_VIEWS.forEach(v => {
        const b = document.getElementById('forensics-tab-' + v);
        if (!b) return;
        const aktivni = (v === _forensicsView);
        b.style.borderColor = aktivni ? 'var(--accent)' : '';
        b.style.color = aktivni ? 'var(--accent)' : '';
        b.style.fontWeight = aktivni ? '700' : '';
        b.setAttribute('aria-current', aktivni ? 'true' : 'false');
    });
    _forensicsSyncControls();
    _renderForensics();
}

function _forensicsSyncControls() {
    const povolene = _FORENSIC_CONTROLS[_forensicsView] || [];
    [['host', 'forensics-ctl-host'], ['hours', 'forensics-ctl-hours'],
     ['filter', 'forensics-ctl-filter'], ['flat', 'forensics-ctl-flat'],
     ['expand', 'forensics-ctl-expand'], ['query', 'forensics-ctl-query']]
        .forEach(([klic, id]) => {
            const el = document.getElementById(id);
            if (el) el.style.display = povolene.includes(klic) ? '' : 'none';
        });
}

// ── Načítání ───────────────────────────────────────────────────────────────

function _forensicsHost() {
    return ((document.getElementById('forensics-host') || {}).value || '').trim();
}

function loadForensicsAR() {
    const host = _forensicsHost();
    return fetch(`/api/forensics/auto-response?${host ? 'host=' + encodeURIComponent(host) : ''}`)
        .then(r => r.json())
        .then(d => { _forensicsAR = d || { items: [] }; })
        .catch(() => { _forensicsAR = { items: [] }; });
}

function loadForensics(tiche) {
    const body = document.getElementById('forensics-body');
    // Při automatické obnově se obsah NEMAŽE na spinner: blikání seznamu
    // pod rukou je horší než o patnáct sekund starší data.
    if (body && !tiche) {
        body.innerHTML = `<div style="padding:30px; text-align:center; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    }
    _forensicsLoading = true;
    _forensicsRenderLive();

    const hoursSel = (document.getElementById('forensics-hours') || {}).value || '24';
    const host = _forensicsHost();
    // Vlastni okno od-do: odesila se ISO bez zony (mistni cas prohlizece),
    // server ho prevede. Bez vyplneneho "od" plati 24 h.
    const vlastni = hoursSel === 'custom';
    const rng = document.getElementById('forensics-ctl-range');
    if (rng) rng.style.display = vlastni ? 'inline-flex' : 'none';
    const od = vlastni ? ((document.getElementById('forensics-since') || {}).value || '') : '';
    const doo = vlastni ? ((document.getElementById('forensics-until') || {}).value || '') : '';
    const hours = vlastni ? '2160' : hoursSel;
    const qs = `hours=${encodeURIComponent(hours)}` + (host ? `&host=${encodeURIComponent(host)}` : '')
        + (od ? `&since=${encodeURIComponent(od)}` : '') + (doo ? `&until=${encodeURIComponent(doo)}` : '');

    return Promise.all([
        fetch(`/api/forensics/timeline?${qs}`).then(r => r.json()).catch(() => ({ events: [] })),
        fetch(`/api/forensics/security-log?${host ? 'host=' + encodeURIComponent(host) : ''}`)
            .then(r => r.json()).catch(() => ({ events: [], exists: false })),
    ]).then(([tl, sl]) => {
        _forensicsData = { events: tl.events || [], seclog: sl || { events: [] } };
        return loadForensicsAR();
    }).then(() => {
        _forensicsLastLoad = new Date().toISOString();
        _forensicsLoading = false;
        _forensicsRenderLive();
        // V pohledu hledání se výsledek nepřekresluje: dotaz spouští
        // uživatel a sám od sebe se měnit nemá.
        if (_forensicsView !== 'search') _renderForensics();
    }).catch(() => {
        _forensicsLoading = false;
        _forensicsRenderLive();
        if (body && !tiche) {
            body.innerHTML = `<div style="padding:20px; text-align:center; color:var(--error);"><i class="fa-solid fa-circle-exclamation"></i> ${t('load_error')}</div>`;
        }
    });
}

function runForensicsSearch() {
    const q = ((document.getElementById('forensics-q') || {}).value || '').trim();
    const body = document.getElementById('forensics-body');
    if (!q) { _forensicsSearch = { term: '', sources: {}, total: 0 }; _renderForensics(); return; }
    if (body) body.innerHTML = `<div style="padding:30px; text-align:center; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    fetch(`/api/forensics/search?q=${encodeURIComponent(q)}&hours=168`)
        .then(r => r.json())
        .then(d => { _forensicsSearch = d || { sources: {}, total: 0 }; _renderForensics(); })
        .catch(() => {
            if (body) body.innerHTML = `<div style="padding:20px; text-align:center; color:var(--error);">${t('load_error')}</div>`;
        });
}

function exportForensicsIncident() {
    const host = _forensicsHost();
    const hours = (document.getElementById('forensics-hours') || {}).value || '24';
    window.open(`/api/forensics/export?hours=${encodeURIComponent(hours)}`
                + (host ? `&host=${encodeURIComponent(host)}` : ''), '_blank');
}

// ── Pomocné vykreslování ───────────────────────────────────────────────────

function _forensicsPrazdno(ikona, text, podtext) {
    return `<div style="padding:40px 20px; text-align:center; color:var(--text-muted);">
        <i class="fa-solid ${ikona}" style="font-size:2em; opacity:.3; display:block; margin-bottom:12px;"></i>
        <div>${text}</div>
        ${podtext ? `<div style="font-size:.85em; opacity:.8; margin-top:6px;">${podtext}</div>` : ''}
    </div>`;
}

// Udalosti v case: 24 sloupcu pres cele okno (od nejstarsi po nejnovejsi).
function _forensicsHistogram(rows) {
    const ts = rows.map(r => Date.parse(r.ts)).filter(x => !isNaN(x));
    if (ts.length < 2) return '';
    const min = Math.min(...ts), max = Math.max(...ts), N = 24;
    const krok = Math.max(1, (max - min) / N);
    const b = new Array(N).fill(0);
    ts.forEach(x => { b[Math.min(N - 1, Math.floor((x - min) / krok))]++; });
    const mx = Math.max(...b) || 1;
    const fmt = x => new Date(x).toLocaleString(undefined, {month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit'});
    const sloupce = b.map((v, i) => `<div title="${fmt(min + i * krok)}: ${v}" style="flex:1;min-width:3px;height:${Math.max(2, Math.round(26 * v / mx))}px;background:var(--accent);opacity:.75;border-radius:1px 1px 0 0;"></div>`).join('');
    return `<div style="flex:1 1 260px;min-width:200px;background:var(--input-bg);border:1px solid var(--border);border-radius:4px;padding:4px 8px;">
        <div style="display:flex;align-items:flex-end;gap:2px;height:28px;">${sloupce}</div>
        <div style="display:flex;justify-content:space-between;font-size:.68em;color:var(--text-muted);"><span>${fmt(min)}</span><span>${fmt(max)}</span></div></div>`;
}

function _forensicsDlazdice(obsah) {
    return `<div style="background:var(--input-bg); border:1px solid var(--border); border-radius:4px; padding:5px 10px; font-size:.8em; white-space:nowrap;">${obsah}</div>`;
}

// Hlavicka sloupcu. Bez ni bylo pet nepopsanych poli a neslo poznat, co
// ktere znamena — ani co znaci "—" v prazdnem sloupci.
function _forensicsHead(sBarvou) {
    const h = sBarvou
        ? `<span></span><span>${t('md_fx_when')}</span><span>${t('md_fx_kind')}</span><span>${t('md_fx_host')}</span><span>${t('md_fx_who')}</span><span>${t('md_fx_detail')}</span>`
        : `<span>${t('md_fx_when')}</span><span>${t('md_fx_kind')}</span><span>${t('md_fx_who')}</span><span>${t('md_fx_detail')}</span>`;
    return `<div class="fx-head${sBarvou ? '' : ' fx-nested'}">${h}</div>`;
}

function _forensicsRow(r, sBarvou) {
    const warn = r.severity === 'warning';
    const cls = `fx-row${warn ? ' fx-warn' : ''}${sBarvou ? '' : ' fx-nested'}`;
    const ikona = sBarvou
        ? `<span><i class="fa-solid ${_FORENSIC_ICONS[r.source] || 'fa-shield-halved'}" style="opacity:.55;"></i></span>`
        : '';
    const stroj = sBarvou ? `<span class="fx-host">${_escape(r.host || '—')}</span>` : '';
    // Tecka u casu: zavaznost nesmi stat jen na tenkem pruhu vlevo.
    return `<div class="${cls}" title="${_escape(r.source || '')}">
        ${ikona}
        <span class="fx-ts"><span class="fx-dot"></span>${_escape(fmtTs(r.ts))}</span>
        <span class="fx-kind"><b>${_escape(r.kind || '')}</b></span>
        ${stroj}
        <span class="fx-actor">${_escape(r.actor || '—')}</span>
        <span class="fx-detail">${_escape(r.detail || '')}</span>
    </div>`;
}

function _forensicsToggleAll(open) {
    document.querySelectorAll('#forensics-body details[data-group-key]').forEach(d => {
        d.open = open;
        _forensicsOpenState.set(d.dataset.groupKey, open);
    });
}

function _forensicsObnovStav() {
    document.querySelectorAll('#forensics-body details[data-group-key]').forEach(d => {
        const st = _forensicsOpenState.get(d.dataset.groupKey);
        if (st !== undefined) d.open = st;
        d.addEventListener('toggle', () => _forensicsOpenState.set(d.dataset.groupKey, d.open));
    });
}

// ── Data pro seznam ────────────────────────────────────────────────────────

function _forensicsRows() {
    const f = (((document.getElementById('forensics-filter') || {}).value) || '').toLowerCase();
    let rows;
    if (_forensicsView === 'seclog') {
        rows = (_forensicsData.seclog.events || []).map(e => ({
            ts: e.ts, source: 'seclog', kind: e.event || '?', host: e.host || '',
            actor: e.actor || '', detail: `${e.key || ''} ${e.message || ''}`.trim(),
            severity: (e.event === 'new' || e.event === 'auto_response') ? 'warning' : 'info',
        }));
    } else {
        rows = _forensicsData.events || [];
    }
    if (!f) return rows;
    return rows.filter(r => [r.kind, r.host, r.actor, r.detail, r.source]
        .join(' ').toLowerCase().includes(f));
}

// ── Vykreslení jednotlivých pohledů ────────────────────────────────────────

function _renderForensicsAR() {
    const items = (_forensicsAR.items || []);
    if (!items.length) {
        return _forensicsPrazdno('fa-bolt', t('md_fx_ar_empty'),
            t('md_fx_ar_empty_hint'));
    }
    return items.map(z => {
        const provedeno = z.executed;
        const barva = provedeno ? 'var(--error)' : 'var(--text-muted)';
        const odznak = provedeno
            ? `<span style="color:var(--error); font-weight:700;">${t('md_fx_executed_caps')}</span>`
            : `<span style="color:var(--text-muted);">${t('md_fx_not_executed')}</span>`;
        const radky = [];
        if (z.trigger) radky.push(`${t('md_fx_trigger')}: <b>${_escape(z.trigger)}</b>`);
        if (z.user) radky.push(`${t('md_fx_account')}: <b>${_escape(z.user)}</b>`);
        // U neprovedeného zásahu je toto to hlavní: co by se bylo stalo.
        if ((z.steps || []).length) {
            radky.push(`${provedeno ? t('md_fx_steps') : t('md_fx_would')}: ${_escape(z.steps.join(', '))}`);
        }
        if ((z.skipped || []).length) radky.push(`${t('md_fx_skipped')}: ${_escape(z.skipped.join('; '))}`);
        if (z.refused) radky.push(`<span style="color:var(--warning,#f0ad4e);">${t('md_fx_reason')}: ${_escape(z.refused)}</span>`);
        if (z.undo) radky.push(`${t('md_fx_undo')}: <code>${_escape(z.undo)}</code>`);
        return `<div style="padding:9px 14px; border-bottom:1px solid var(--border); border-left:3px solid ${barva};">
            <div style="display:flex; gap:10px; align-items:center; font-size:.82em; flex-wrap:wrap;">
                <span style="font-family:monospace; color:var(--text-muted); min-width:150px;">${_escape(fmtTs(z.ts))}</span>
                <span style="min-width:108px;">${_escape(z.host || '—')}</span>
                ${odznak}
            </div>
            ${radky.length ? `<div style="font-size:.8em; color:var(--text-muted); margin-top:4px; word-break:break-word;">${radky.join(' · ')}</div>` : ''}
            ${z.detail ? `<div style="font-size:.78em; color:var(--text-muted); margin-top:4px; opacity:.8; word-break:break-word; overflow-wrap:anywhere;">${_escape(z.detail)}</div>` : ''}
        </div>`;
    }).join('');
}

function _renderForensicsSearch() {
    const src = _forensicsSearch.sources || {};
    const klice = Object.keys(src).sort();
    if (!_forensicsSearch.term) {
        return _forensicsPrazdno('fa-magnifying-glass',
            t('md_fx_search_prompt'),
            t('md_fx_search_scope'));
    }
    if (!klice.length) {
        return _forensicsPrazdno('fa-circle-question',
            t('md_fx_term_not_found', {term: _escape(_forensicsSearch.term)}),
            t('md_fx_term_hint'));
    }
    return klice.map(k => {
        const rows = src[k] || [];
        return `<details data-group-key="q:${_escape(k)}" open style="border-bottom:1px solid var(--border);">
            <summary style="cursor:pointer; padding:8px 14px; display:flex; gap:10px; align-items:center; background:rgba(255,255,255,0.02);">
                <i class="fa-solid ${_FORENSIC_ICONS[k] || 'fa-shield-halved'}" style="opacity:.6;"></i>
                <b style="font-size:.9em;">${_escape(k)}</b>
                <span style="color:var(--text-muted); font-size:.8em;">${t('md_fx_hits_n', {n: rows.length})}</span>
            </summary>
            ${rows.map(r => _forensicsRow(r, true)).join('')}
        </details>`;
    }).join('');
}

function _renderForensicsSeznam(rows) {
    const seskupit = !document.getElementById('forensics-flat')?.checked;
    if (!seskupit) {
        return _forensicsHead(true) + rows.map(r => _forensicsRow(r, true)).join('');
    }

    // Dvě úrovně: stroj → druh události. Záznamy jednoho stroje tak drží
    // pohromadě, místo aby se proložily napříč flotilou.
    const podleStroje = new Map();
    rows.forEach(r => {
        const stroj = r.host || t('md_fx_no_host');
        if (!podleStroje.has(stroj)) podleStroje.set(stroj, []);
        podleStroje.get(stroj).push(r);
    });

    return [...podleStroje.entries()]
        .sort((a, b) => b[1].length - a[1].length)
        .map(([stroj, zaznamy]) => {
            const varovani = zaznamy.filter(r => r.severity === 'warning').length;
            const podleDruhu = new Map();
            zaznamy.forEach(r => {
                if (!podleDruhu.has(r.kind)) podleDruhu.set(r.kind, []);
                podleDruhu.get(r.kind).push(r);
            });
            const vnitrek = [...podleDruhu.entries()]
                .sort((a, b) => b[1].length - a[1].length)
                .map(([druh, dz]) => `<details data-group-key="k:${_escape(stroj)}:${_escape(druh)}" style="border-top:1px solid var(--border);">
                    <summary style="cursor:pointer; padding:5px 14px 5px 26px; font-size:.82em; display:flex; gap:8px; align-items:center;">
                        <i class="fa-solid ${_FORENSIC_ICONS[dz[0].source] || 'fa-shield-halved'}" style="opacity:.55; width:14px;"></i>
                        <b>${_escape(druh)}</b>
                        <span style="color:var(--text-muted);">${dz.length}×</span>
                        <span style="color:var(--text-muted); font-size:.9em; margin-left:auto; font-family:monospace;">${_escape(fmtTs(dz[0].ts))}</span>
                    </summary>
                    ${_forensicsHead(false)}${dz.map(r => _forensicsRow(r, false)).join('')}
                </details>`).join('');

            return `<details data-group-key="h:${_escape(stroj)}" style="border-bottom:1px solid var(--border);">
                <summary style="cursor:pointer; padding:8px 14px; display:flex; gap:10px; align-items:center; background:rgba(255,255,255,0.02);">
                    <i class="fa-solid fa-server" style="opacity:.6;"></i>
                    <b style="font-size:.9em;">${_escape(stroj)}</b>
                    <span style="color:var(--text-muted); font-size:.8em;">${t('md_fx_records_n', {n: zaznamy.length})}</span>
                    ${varovani ? `<span style="color:var(--warning,#f0ad4e); font-size:.8em;">${t('md_fx_attention_n', {n: varovani})}</span>` : ''}
                    <span style="color:var(--text-muted); font-size:.78em; margin-left:auto; font-family:monospace;">${_escape(fmtTs(zaznamy[0].ts))}</span>
                </summary>
                ${vnitrek}
            </details>`;
        }).join('');
}

function _renderForensics() {
    const bodyEl = document.getElementById('forensics-body');
    const tilesEl = document.getElementById('forensics-tiles');
    const statsEl = document.getElementById('forensics-stats');
    const noteEl = document.getElementById('forensics-note');
    if (!bodyEl) return;

    const sl = _forensicsData.seclog || {};
    let dlazdice = '', pocet = '';

    if (_forensicsView === 'ar') {
        const items = _forensicsAR.items || [];
        const provedeno = items.filter(z => z.executed).length;
        dlazdice = _forensicsDlazdice(`${t('md_fx_actions_lc')} <b style="color:var(--accent);">${items.length}</b>`)
                 + _forensicsDlazdice(`${t('md_fx_executed_lc')} <b style="color:${provedeno ? 'var(--error)' : 'var(--text-muted)'};">${provedeno}</b>`);
        pocet = t('md_fx_records_n', {n: items.length});
        bodyEl.innerHTML = _renderForensicsAR();
        if (noteEl) noteEl.textContent = t('md_fx_ar_note');

    } else if (_forensicsView === 'search') {
        dlazdice = _forensicsDlazdice(`${t('md_fx_hits_lc')} <b style="color:var(--accent);">${_forensicsSearch.total || 0}</b>`);
        if (_forensicsSearch.term) dlazdice += _forensicsDlazdice(`${t('md_fx_term_lc')} <b>${_escape(_forensicsSearch.term)}</b>`);
        pocet = _forensicsSearch.term ? t('md_fx_hits_n', {n: _forensicsSearch.total || 0}) : '';
        bodyEl.innerHTML = _renderForensicsSearch();
        if (noteEl) noteEl.textContent = t('md_fx_search_scope');

    } else {
        const rows = _forensicsRows();
        const pocty = {};
        rows.forEach(r => { pocty[r.source] = (pocty[r.source] || 0) + 1; });
        dlazdice = Object.keys(pocty).sort().map(src =>
            _forensicsDlazdice(`<i class="fa-solid ${_FORENSIC_ICONS[src] || 'fa-circle-info'}" style="opacity:.7;"></i> ${_escape(src)} <b style="color:var(--accent);">${pocty[src]}</b>`)
        ).join('');
        // Souhrnne statistiky okna: kolik stroju a aktoru, kolik varovani,
        // a jak se udalosti rozlozily v case.
        if (rows.length) {
            const hosty = new Set(rows.map(r => r.host).filter(Boolean));
            const aktori = new Set(rows.map(r => r.actor).filter(Boolean));
            const varovani = rows.filter(r => ['warning', 'critical', 'high', 'error'].includes(String(r.severity || '').toLowerCase())).length;
            dlazdice += _forensicsDlazdice(`<i class="fa-solid fa-server" style="opacity:.7;"></i> ${t('forensics_hosts')} <b>${hosty.size}</b>`)
                      + _forensicsDlazdice(`<i class="fa-solid fa-user" style="opacity:.7;"></i> ${t('forensics_actors')} <b>${aktori.size}</b>`)
                      + _forensicsDlazdice(`<i class="fa-solid fa-triangle-exclamation" style="opacity:.7;"></i> ${t('forensics_warnings')} <b style="color:${varovani ? 'var(--error)' : 'var(--text-muted)'};">${varovani}</b>`)
                      + _forensicsHistogram(rows);
        }
        if (_forensicsView === 'seclog') {
            dlazdice += _forensicsDlazdice(sl.exists
                ? t('md_fx_file_lines', {n: sl.total_lines})
                : `<span style="color:var(--error);">${t('md_fx_file_missing')}</span>`);
            if (noteEl) noteEl.textContent = t('md_fx_seclog_note');
        } else if (noteEl) {
            noteEl.textContent = t('md_fx_limit_note');
        }
        pocet = t('md_fx_records_n', {n: rows.length});
        bodyEl.innerHTML = rows.length
            ? _renderForensicsSeznam(rows)
            : _forensicsPrazdno('fa-magnifying-glass', t('md_fx_window_empty'),
                                t('md_fx_window_hint'));
    }

    if (tilesEl) tilesEl.innerHTML = dlazdice;
    if (statsEl) statsEl.textContent = pocet;
    _forensicsObnovStav();
}

function exportForensicsCSV() {
    const rows = (_forensicsView === 'ar')
        ? (_forensicsAR.items || []).map(z => ({
            ts: z.ts, source: 'auto_response', kind: z.executed ? 'provedeno' : 'neprovedeno',
            host: z.host, actor: z.user || '',
            detail: [z.trigger, (z.steps || []).join('|'), z.refused, z.detail]
                .filter(Boolean).join(' / '),
        }))
        : _forensicsRows();
    const hlavicka = ['cas', 'zdroj', 'druh', 'stroj', 'aktor', 'detail'];
    const esc = v => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`;
    const csv = [hlavicka.join(',')].concat(
        rows.map(r => [r.ts, r.source, r.kind, r.host, r.actor, r.detail].map(esc).join(','))
    ).join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(["﻿" + csv], { type: 'text/csv;charset=utf-8' }));
    a.download = `sentinel-forenzni-${_forensicsView}-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
}

// Esc zavírá modal. Bez toho se musí mířit na křížek, což je u modalu
// otevřeného přes celou obrazovku zbytečné.
document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const m = document.getElementById('forensics-modal');
    if (m && m.style.display !== 'none') closeForensics();
});

// ─────────────────────────────────────────────────────────────────────────
// Inventar od sentinel-overwatch
//
// Je to INVENTAR, ne seznam vad: jsou tu i zdrave uzly, aby byl videt stav
// celeho clusteru i kdyz nic nehori.
// ─────────────────────────────────────────────────────────────────────────
let _owNodes = [];
let _owSummary = {clustery: [], uzlu: 0, vadnych: 0};
let _owReporters = [];
let _owDetails = {};          // host -> /api/overwatch/detail
let _owCur = null;            // otevreny hlasic v pod-okne
let _owCurTab = 'findings';

// Oblasti nalezu (state_overwatch.oblast) v poradi zobrazeni.
const _OW_OBLASTI = [
    ['slurm', 'fa-diagram-project'], ['services', 'fa-gears'], ['disks', 'fa-hard-drive'],
    ['ib', 'fa-network-wired'], ['sssd', 'fa-id-card'], ['root', 'fa-user-secret'],
    ['ai', 'fa-robot'], ['network', 'fa-ethernet'], ['security', 'fa-shield-halved'],
    ['hardware', 'fa-microchip'], ['other', 'fa-circle-question'],
];
const _OW_SEV = {critical: 0, high: 1, medium: 2, low: 3};

function _owAreaName(o) {
    return ({slurm: t('ow_area_slurm'), services: t('ow_area_services'), disks: t('ow_area_disks'),
             ib: t('ow_area_ib'), sssd: t('ow_area_sssd'), root: t('ow_area_root'), ai: t('ow_area_ai'),
             network: t('ow_area_network'), security: t('ow_area_security'), hardware: t('ow_area_hardware'),
             other: t('ow_area_other')})[o] || o;
}

function _owStari(s) {
    if (s == null) return '—';
    return s < 120 ? `${s} s` : s < 7200 ? `${Math.round(s / 60)} min` : `${Math.round(s / 3600)} h`;
}

function _owSevChip(sev) {
    const s = sev || 'low';
    return `<span class="ow-sev ow-sev-${_escape(s)}">${_escape(t('sev_' + s) || s)}</span>`;
}

function _owZIndex(el) {
    const maxZ = Math.max(1000, ...[...document.querySelectorAll('.modal-overlay')]
        .filter(x => x !== el && getComputedStyle(x).display !== 'none')
        .map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    el.style.zIndex = String(maxZ + 1);
}

function _owOverlay(id, onClose) {
    let m = document.getElementById(id);
    if (!m) {
        m = document.createElement('div');
        m.id = id; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = e => { if (e.target === m) onClose(); };
        document.body.appendChild(m);
    }
    _owZIndex(m);
    m.style.display = 'flex';
    return m;
}

// ── 1. uroven: karta za kazdy cluster / server ────────────────────────────

function openOverwatch() {
    const modal = document.getElementById('overwatch-modal');
    if (modal) modal.style.display = 'flex';
    const body = document.getElementById('ow-body');
    if (!_owReporters.length && body) {
        body.innerHTML = `<div style="padding:30px; text-align:center; color:var(--text-muted);">
            <i class="fa-solid fa-spinner fa-spin"></i></div>`;
    }
    Promise.all([
        fetch('/api/overwatch/summary').then(r => r.json()).catch(() => null),
        fetch('/api/overwatch/reporters').then(r => r.json()).catch(() => null),
        fetch('/api/overwatch/nodes?limit=20000').then(r => r.json()).catch(() => null),
    ]).then(async ([souhrn, hl, seznam]) => {
        if (souhrn) _owSummary = souhrn;
        _owReporters = (hl && hl.reporters) || [];
        _owNodes = (seznam && seznam.nodes) || [];
        const det = await Promise.all(_owReporters.map(r =>
            fetch('/api/overwatch/detail?host=' + encodeURIComponent(r.host) + '&lang=' + (currentLang === 'en' ? 'en' : 'cs')).then(x => x.ok ? x.json() : null).catch(() => null)));
        _owDetails = {};
        _owReporters.forEach((r, i) => { if (det[i]) _owDetails[r.host] = det[i]; });
        _owRender();
        if (_owCur && document.getElementById('ow-sub-modal')?.style.display !== 'none') _owSubRender();
    });
}

function closeOverwatch() {
    const m = document.getElementById('overwatch-modal');
    if (m) m.style.display = 'none';
}

function closeOverwatchOutside(ev) {
    if (ev && ev.target && ev.target.id === 'overwatch-modal') closeOverwatch();
}

// Infrastructure units: a cluster (all its reporters together) or a standalone
// server. The reporter list already carries the cluster of a sibling reporter.
function _owUnits() {
    const units = {};
    _owReporters.forEach(r => {
        const key = r.cluster || r.host;
        const u = units[key] = units[key] || {key, cluster: r.cluster || '', reporters: [], issues: [],
                                               uzlu: 0, vadnych: 0, ignorovanych: 0, off: 0, stari: null, verze: new Set()};
        u.reporters.push(r);
        if (!r.online) u.off++;
        // One reporter reads the scheduler; the others have no inventory.
        if (r.uzlu > u.uzlu) Object.assign(u, {uzlu: r.uzlu, vadnych: r.vadnych, ignorovanych: r.ignorovanych || 0});
        if (r.stari_s != null && (u.stari == null || r.stari_s < u.stari)) u.stari = r.stari_s;
        const d = _owDetails[r.host] || {};
        (d.issues || []).forEach(i => u.issues.push(Object.assign({host: r.host}, i)));
        if (d.agent && d.agent.agent_version) u.verze.add(d.agent.agent_version);
    });
    Object.values(units).forEach(u => u.reporters.sort((a, b) => a.host.localeCompare(b.host, undefined, {numeric: true})));
    const worst = u => Math.min(9, ...u.issues.map(i => _OW_SEV[i.severity] ?? 9));
    return Object.values(units).sort((x, y) => (y.off > 0) - (x.off > 0) || worst(x) - worst(y)
        || String(x.key).localeCompare(String(y.key)));
}

function _owShort(host) { return String(host || '').split('.')[0]; }

function _owStateChip(u) {
    if (u.off) return `<span class="ra-chip bad">${_escape(t('ow_state_offline', {n: u.off}))}</span>`;
    const w = Math.min(9, ...u.issues.map(i => _OW_SEV[i.severity] ?? 9));
    if (w <= 1) return `<span class="ra-chip bad">${_escape(t('ow_state_problems'))}</span>`;
    if (w <= 2) return `<span class="ra-chip warn">${_escape(t('ow_state_problems'))}</span>`;
    return `<span class="ra-chip ok">${_escape(t('ow_state_ok'))}</span>`;
}

function _owHealthBar(u) {
    if (!u.uzlu) return '';
    const ok = u.uzlu - u.vadnych - u.ignorovanych;
    const pct = n => (100 * n / u.uzlu).toFixed(2) + '%';
    return `<div class="ow-hbar" title="${_escape(t('ow_nodes_line', {ok, bad: u.vadnych, ign: u.ignorovanych, tot: u.uzlu}))}">
            <i style="width:${pct(ok)}; background:var(--success);"></i><i style="width:${pct(u.vadnych)}; background:var(--warning);"></i><i style="width:${pct(u.ignorovanych)}; background:var(--border);"></i></div>
        <div class="ow-card-n">${_escape(t('ow_nodes_line', {ok, bad: u.vadnych, ign: u.ignorovanych, tot: u.uzlu}))}</div>`;
}

function _owRender() {
    const body = document.getElementById('ow-body');
    const empty = document.getElementById('ow-empty');
    const stats = document.getElementById('ow-stats');
    if (!body) return;
    const units = _owUnits();
    const off = _owReporters.filter(r => !r.online).length;
    if (stats) stats.textContent = t('ow_stats_reporters', {u: units.length, n: _owReporters.length, off: off});
    if (!_owReporters.length) {
        body.innerHTML = '';
        if (empty) empty.style.display = 'block';
        return;
    }
    if (empty) empty.style.display = 'none';
    body.innerHTML = units.map(u => {
        const podle = {};
        u.issues.forEach(i => { (podle[i.oblast] = podle[i.oblast] || []).push(i); });
        const chips = _OW_OBLASTI.filter(([o]) => podle[o]).map(([o, ik]) => {
            const nejhorsi = podle[o].map(i => i.severity).sort((a, b) => (_OW_SEV[a] ?? 9) - (_OW_SEV[b] ?? 9))[0];
            return `<span class="ow-chip ow-sev-b-${_escape(nejhorsi || 'low')}"><i class="fa-solid ${ik}"></i> ${_escape(_owAreaName(o))} ${podle[o].length}</span>`;
        }).join('');
        const hl = u.reporters.map(r => `<span class="ow-rep" title="${_escape(r.host)}"><i class="ra-dot" style="background:${r.online ? 'var(--success)' : 'var(--error)'}"></i>${_escape(_owShort(r.host))}</span>`).join('');
        return `<button type="button" class="ow-card ${u.off ? 'off' : ''}" onclick="_owOpenReporter(${_escape(JSON.stringify(u.key))})">
            <div class="ow-card-h">
                <i class="fa-solid ${u.uzlu ? 'fa-diagram-project' : 'fa-server'} ow-muted"></i>
                <b>${_escape(u.cluster || _owShort(u.key))}</b>
                <span class="ow-muted" style="font-size:.78em;">${_escape(u.uzlu ? t('ow_kind_cluster') : t('ow_kind_server'))}</span>
                <span style="margin-left:auto;">${_owStateChip(u)}</span>
            </div>
            <div class="ow-reps">${hl}</div>
            ${_owHealthBar(u)}
            <div class="ow-chips">${chips || `<span class="ow-muted">${_escape(t('ow_no_findings'))}</span>`}</div>
            <div class="ow-card-f ow-muted">${_escape(t('dev_last_report', {t: _owStari(u.stari)}))}${u.verze.size ? ' · v' + _escape([...u.verze].join(', ')) : ''}</div>
        </button>`;
    }).join('');
}

// ── 2. uroven: pod-okno celku (Nalezy / Uzly / Servery) ─────────────────

function _owCurUnit() { return _owUnits().find(u => u.key === _owCur); }

function _owUnitNodes(u) {
    const hosts = new Set(u.reporters.map(r => r.host));
    return _owNodes.filter(n => hosts.has(n.hlasil) || (!n.hlasil && u.cluster && n.cluster === u.cluster));
}

function _owOpenReporter(key) {
    _owCur = key;
    _owCurTab = 'findings';
    _owOverlay('ow-sub-modal', _owCloseSub);
    _owSubRender();
}

function _owCloseSub() {
    const m = document.getElementById('ow-sub-modal');
    if (m) m.style.display = 'none';
}

function _owSubTab(tab) {
    _owCurTab = tab;
    _owSubRender();
}

function _owSubRender() {
    const m = document.getElementById('ow-sub-modal');
    const u = _owCurUnit();
    if (!m || !u) return;
    const uzly = _owUnitNodes(u);
    if (_owCurTab === 'nodes' && !uzly.length) _owCurTab = 'findings';
    // Rozepsany filtr a zaskrtnuti musi prezit obnovu (pouceni z 42h).
    const q = document.getElementById('ow-n-q')?.value || '';
    const jenVadne = !!document.getElementById('ow-n-bad')?.checked;
    const zalozky = [['findings', 'fa-triangle-exclamation', t('ow_tab_findings'), u.issues.length]];
    if (uzly.length) zalozky.push(['nodes', 'fa-server', t('ow_tab_nodes'), uzly.length]);
    zalozky.push(['server', 'fa-desktop', t('ow_tab_servers'), u.reporters.length]);
    m.innerHTML = `<div class="modal ow-sub" style="width:1000px; max-width:97%; max-height:90vh; display:flex; flex-direction:column;">
        <div class="modal-header">
            <span><i class="fa-solid ${u.uzlu ? 'fa-diagram-project' : 'fa-server'}" style="color:var(--accent);"></i> ${_escape(u.cluster || _owShort(u.key))}
                <span class="ow-muted" style="font-size:.75em; margin-left:8px;">${_owStateChip(u)} ${_escape(t('dev_last_report', {t: _owStari(u.stari)}))}</span></span>
            <i class="fa-solid fa-xmark" style="cursor:pointer" onclick="_owCloseSub()"></i>
        </div>
        <div class="ow-tabs">${zalozky.map(([k, ik, n, c]) => `<button type="button" class="ow-tab ${_owCurTab === k ? 'active' : ''}" onclick="_owSubTab('${k}')"><i class="fa-solid ${ik}"></i> ${_escape(n)} <span class="ow-tab-n">${c}</span></button>`).join('')}</div>
        <div class="modal-body" style="padding:14px; flex:1; overflow-y:auto; overflow-x:hidden; background:var(--bg);" id="ow-sub-body"></div>
    </div>`;
    const b = document.getElementById('ow-sub-body');
    if (_owCurTab === 'findings') b.innerHTML = _owFindingsHtml(u.issues, u.reporters.length > 1);
    else if (_owCurTab === 'nodes') {
        b.innerHTML = `<div class="ow-filters">
                <input id="ow-n-q" class="ow-in" placeholder="${_escape(t('ow_filter_ph'))}" oninput="_owNodesTable()">
                <label><input type="checkbox" id="ow-n-bad" onchange="_owNodesTable()"> ${_escape(t('ow_bad_only'))}</label>
                <span id="ow-n-count" class="ow-muted" style="margin-left:auto; font-size:.82em;"></span>
            </div><div id="ow-n-table"></div>`;
        document.getElementById('ow-n-q').value = q;
        document.getElementById('ow-n-bad').checked = jenVadne;
        _owNodesTable();
    } else {
        b.innerHTML = u.reporters.map((r, i) => `<div class="ow-sec ow-srv"><h4><i class="ra-dot" style="background:${r.online ? 'var(--success)' : 'var(--error)'}"></i> ${_escape(r.host)}</h4><div id="ow-srv-${i}"></div></div>`).join('');
        u.reporters.forEach((r, i) => _owServerHtml(document.getElementById('ow-srv-' + i), r, _owDetails[r.host] || {}, i));
    }
}

function _owFindingsHtml(iss, showHost) {
    if (!iss.length) return `<div class="ow-empty"><i class="fa-solid fa-circle-check" style="color:var(--success); font-size:1.6em;"></i><p>${_escape(t('ow_no_findings'))}</p></div>`;
    const podle = {};
    iss.forEach(i => { (podle[i.oblast] = podle[i.oblast] || []).push(i); });
    return _OW_OBLASTI.filter(([o]) => podle[o]).map(([o, ik]) => {
        const seznam = podle[o].slice().sort((a, b) => (_OW_SEV[a.severity] ?? 9) - (_OW_SEV[b.severity] ?? 9));
        return `<div class="ow-sec"><h4><i class="fa-solid ${ik}"></i> ${_escape(_owAreaName(o))} <span class="ow-muted">${seznam.length}</span></h4>
            ${seznam.map(i => `<button type="button" class="ow-find" onclick="_openIssueDrawer(${_escape(JSON.stringify(_ovB64(i.key)))})">
                ${_owSevChip(i.severity)}<span class="ow-find-t">${showHost ? `<span class="ow-host">${_escape(_owShort(i.host))}</span> ` : ''}${_escape(i.text)}</span>
                <span class="ow-muted" style="white-space:nowrap;">${_escape(_relTime ? _relTime(i.last_seen) : (i.last_seen || ''))}</span></button>`).join('')}
        </div>`;
    }).join('');
}

function _owNodesTable() {
    const box = document.getElementById('ow-n-table');
    const un = _owCurUnit();
    if (!box || !un) return;
    const q = (document.getElementById('ow-n-q')?.value || '').toLowerCase();
    const jenVadne = !!document.getElementById('ow-n-bad')?.checked;
    let uzly = _owUnitNodes(un);
    const celkem = uzly.length;
    if (jenVadne) uzly = uzly.filter(u => !u.zdravy);
    if (q) uzly = uzly.filter(u => [u.uzel, u.stav, u.duvod].some(v => (v || '').toLowerCase().includes(q)));
    // Vadne nahoru, ignorovane dolu.
    const rad = u => u.ignorovany ? 2 : (u.zdravy ? 1 : 0);
    uzly.sort((a, b) => rad(a) - rad(b) || String(a.uzel).localeCompare(String(b.uzel), undefined, {numeric: true}));
    document.getElementById('ow-n-count').textContent = t('ow_shown_of', {n: uzly.length, total: celkem});
    if (!uzly.length) { box.innerHTML = `<div class="ow-empty">${_escape(t('ow_no_match'))}</div>`; return; }
    box.innerHTML = `<table class="ow-t"><thead><tr><th>${_escape(t('ow_col_node'))}</th><th>${_escape(t('ow_col_state'))}</th><th>${_escape(t('ow_col_reason'))}</th><th>${_escape(t('ow_col_seen'))}</th></tr></thead><tbody>
        ${uzly.map(u => `<tr class="${u.ignorovany ? 'ign' : ''}" onclick="_owOpenNode(${_escape(JSON.stringify(u.uzel))})">
            <td class="mono">${_escape(u.uzel)}${u.nedosazitelny && !u.ignorovany ? `<span title="${_escape(t('ow_unreachable'))}" style="color:var(--warning);">*</span>` : ''}</td>
            <td>${u.ignorovany ? `<span class="ow-muted">${_escape(t('ow_ignored_state'))}</span>` : `<span style="color:${_owStavBarva(u)}">${_escape(u.stav || '?')}</span>`}</td>
            <td class="ow-muted">${_escape(u.duvod || '')}</td>
            <td class="ow-muted">${_escape(_relTime ? _relTime(u.naposledy) : (u.naposledy || ''))}</td></tr>`).join('')}
        </tbody></table>`;
}

function _owStavBarva(u) {
    if (!u.zdravy && (u.stav === 'down' || u.stav === 'fail')) return 'var(--danger)';
    if (!u.zdravy) return 'var(--warning)';
    return 'var(--success)';
}

function _owIps(v) {
    // agents.ip_addresses je v DB JSON retezec, z jinych cest uz seznam.
    if (typeof v === 'string') { try { v = JSON.parse(v); } catch (e) { return v; } }
    return [].concat(v || []).join(', ');
}

async function _owServerHtml(b, r, d, idx) {
    const a = d.agent || {};
    b.innerHTML = `<dl class="inc-d-meta">
            <dt>${_escape(t('hc_state'))}</dt><dd>${_escape(r.online ? t('ow_online') : t('ow_offline'))}</dd>
            <dt>${_escape(t('inc_last_seen'))}</dt><dd>${_escape(fmtTs(r.naposledy))}</dd>
            <dt>${_escape(t('ow_version'))}</dt><dd>${_escape(a.agent_version || '—')}</dd>
            <dt>OS</dt><dd>${_escape(a.os_name || '—')}</dd>
            <dt>IP</dt><dd class="mono">${_escape(_owIps(a.ip_addresses) || '—')}</dd>
        </dl>
        <div style="margin-top:12px; display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" onclick="openHostCard(${_escape(JSON.stringify(r.host))})"><i class="fa-solid fa-desktop"></i> ${_escape(t('ow_open_host_card'))}</button>
            <button type="button" onclick="_owCloseSub(); closeOverwatch(); openIssuesModal('root_audit')"><i class="fa-solid fa-user-shield"></i> Root Audit</button>
        </div>
        <div id="ow-srv-charts-${idx}" style="margin-top:14px;"></div>`;
    const ser = d.series || [];
    const box = document.getElementById('ow-srv-charts-' + idx);
    if (!ser.length || !window.Chart) { box.innerHTML = `<div class="ow-muted" style="font-size:.85em;">${_escape(t('ow_no_metrics'))}</div>`; return; }
    box.innerHTML = ser.map((s, i) => `<div class="ow-sec"><h4>${_escape(s.label || s.name)}</h4><div style="height:120px;"><canvas id="ow-srv-c${idx}-${i}"></canvas></div></div>`).join('');
    const css = getComputedStyle(document.body);
    const acc = css.getPropertyValue('--accent').trim() || '#0078d4', muted = css.getPropertyValue('--text-muted').trim() || '#888';
    ser.forEach((s, i) => new Chart(document.getElementById('ow-srv-c' + idx + '-' + i), {type: 'line',
        data: {labels: s.points.map(p => fmtClock(p[0])), datasets: [{data: s.points.map(p => p[1]), borderColor: acc, borderWidth: 1.5, pointRadius: 0}]},
        options: {animation: false, responsive: true, maintainAspectRatio: false, plugins: {legend: {display: false}},
            scales: {x: {ticks: {color: muted, maxTicksLimit: 6}}, y: {ticks: {color: muted, maxTicksLimit: 4}}}}}));
}

// ── 3. uroven: pod-okno uzlu ─────────────────────────────────────────────

function _owOpenNode(jmeno) {
    const un = _owCurUnit();
    const u = un && _owUnitNodes(un).find(x => x.uzel === jmeno);
    if (!u) return;
    const d = {issues: un.issues};
    // Souvisejici nalezy: text zminuje jmeno uzlu (nalez je na duvod, ne na uzel).
    const re = new RegExp('(^|[^A-Za-z0-9-])' + jmeno.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^A-Za-z0-9-])');
    // Nalez je na DUVOD (ne na uzel), takze se paruje i podle duvodu uzlu.
    const souv = (d.issues || []).filter(i => re.test(i.text || '') || (u.duvod && (i.text || '').includes(u.duvod)));
    const m = _owOverlay('ow-node-modal', () => { document.getElementById('ow-node-modal').style.display = 'none'; });
    m.innerHTML = `<div class="modal" style="width:560px; max-width:95%;">
        <div class="modal-header"><span><i class="fa-solid fa-server" style="color:var(--accent);"></i> <span class="mono">${_escape(u.uzel)}</span>
            <span class="ow-muted" style="font-size:.75em;">${_escape(u.cluster || '')}</span></span>
            <i class="fa-solid fa-xmark" style="cursor:pointer" onclick="document.getElementById('ow-node-modal').style.display='none'"></i></div>
        <div class="modal-body" style="padding:14px;">
            <dl class="inc-d-meta">
                <dt>${_escape(t('ow_col_state'))}</dt><dd>${u.ignorovany ? _escape(t('ow_ignored_state')) + ' · ' : ''}<span style="color:${_owStavBarva(u)}">${_escape(u.stav || '?')}</span>${u.nedosazitelny ? ' · ' + _escape(t('ow_unreachable')) : ''}</dd>
                <dt>${_escape(t('ow_col_reason'))}</dt><dd>${_escape(u.duvod || '—')}</dd>
                <dt>${_escape(t('ow_first_seen'))}</dt><dd>${_escape(fmtTs(u.prvni_viden))}</dd>
                <dt>${_escape(t('ow_col_seen'))}</dt><dd>${_escape(fmtTs(u.naposledy))}</dd>
                <dt>${_escape(t('ow_reported_by'))}</dt><dd>${_escape(u.hlasil || '—')}</dd>
            </dl>
            <h4 style="margin:14px 0 6px; font-size:.9em; color:var(--text-muted);">${_escape(t('ow_related'))}</h4>
            ${souv.length ? souv.map(i => `<button type="button" class="ow-find" onclick="_openIssueDrawer(${_escape(JSON.stringify(_ovB64(i.key)))})">${_owSevChip(i.severity)}<span class="ow-find-t">${_escape(i.text)}</span></button>`).join('')
                : `<div class="ow-muted" style="font-size:.85em;">${_escape(t('ow_no_findings'))}</div>`}
        </div></div>`;
}

function exportOverwatchCSV() {
    const cols = ['cluster', 'uzel', 'stav', 'duvod', 'nedosazitelny', 'zdravy', 'ignorovany',
                  'hlasil', 'prvni_viden', 'naposledy'];
    const esc = v => {
        const s = (v === null || v === undefined) ? '' : String(v);
        return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [cols.join(','), ..._owNodes.map(r => cols.map(c => esc(r[c])).join(','))];
    const blob = new Blob([lines.join('\n')], {type: 'text/csv;charset=utf-8'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'overwatch-nodes.csv';
    a.click();
    URL.revokeObjectURL(a.href);
}

// ── Autonomie: historie automatickych zasahu ────────────────────────────────
// Menu polozka existuje jen kdyz je autonomie v configu zapnuta.
async function openAutonomy() {
    let m = document.getElementById('autonomy-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'autonomy-modal';
        m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog');
        m.setAttribute('aria-modal', 'true');
        m.onclick = (e) => { if (e.target === m) m.style.display = 'none'; };
        m.innerHTML = `<div class="modal" style="width:860px;max-width:96%;max-height:90vh;display:flex;flex-direction:column;">
            <div class="modal-header"><span><i class="fa-solid fa-gears" style="color:var(--accent);"></i> ${t('autonomy_title')}</span>
            <i class="fa-solid fa-times" style="cursor:pointer" title="${t('close')}" aria-label="${t('close')}" onclick="document.getElementById('autonomy-modal').style.display='none'"></i></div>
            <div class="modal-body" id="autonomy-body" style="overflow-y:auto;padding:14px 16px;"></div></div>`;
        document.body.appendChild(m);
    }
    m.style.display = 'flex';
    const body = document.getElementById('autonomy-body');
    body.innerHTML = '<div style="text-align:center;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    let d;
    try {
        const r = await fetch('/api/autonomy');
        d = await r.json();
        if (!r.ok) { body.innerHTML = `<div style="color:var(--text-muted);">${_escape(d.error || '?')}</div>`; return; }
    } catch (e) { body.innerHTML = `<div style="color:var(--error);">${_escape(e.message)}</div>`; return; }
    const u = d.updates || {};
    const stav = `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;font-size:.85em;">
        <span class="badge" style="background:rgba(40,167,69,.15);color:var(--success);border:1px solid rgba(40,167,69,.4);"><i class="fa-solid fa-circle-check"></i> ${t('autonomy_on')}</span>
        <span class="badge" style="border:1px solid var(--border);">${t('autonomy_updates')}: ${u.enabled ? t('autonomy_yes') : t('autonomy_no')}</span>
        <span class="badge" style="border:1px solid var(--border);">${t('autonomy_cooldown')}: ${_escape(u.cooldown_hours)} h</span>
        ${(u.exclude_hosts||[]).length ? `<span class="badge" style="border:1px solid var(--border);">${t('autonomy_excluded')}: ${_escape(u.exclude_hosts.join(', '))}</span>` : ''}
    </div>`;
    const h = d.history || [];
    if (!h.length) { body.innerHTML = stav + `<div style="color:var(--text-muted);padding:10px 0;">${t('autonomy_empty')}</div>`; return; }
    const radky = h.map((x, i) => `<tr style="border-bottom:1px solid var(--border);">
        <td style="padding:6px 4px;white-space:nowrap;color:var(--text-muted);">${typeof fmtTs === 'function' ? fmtTs(x.ts) : _escape(x.ts)}</td>
        <td style="padding:6px 4px;font-weight:600;">${_escape(x.host)}</td>
        <td style="padding:6px 4px;">${x.kind === 'update' ? t('autonomy_kind_update') : t('autonomy_kind_rem')}</td>
        <td style="padding:6px 4px;">${x.success ? `<span style="color:var(--success);">✓</span>` : `<span style="color:var(--error);">✗</span>`}
            <details style="display:inline-block;margin-left:6px;"><summary style="cursor:pointer;color:var(--text-muted);font-size:.85em;">${t('autonomy_detail')}</summary>
            <pre style="white-space:pre-wrap;max-height:260px;overflow:auto;font-size:.78em;background:rgba(0,0,0,.25);padding:8px;border-radius:4px;">${_escape(x.detail || '')}</pre></details></td>
    </tr>`).join('');
    body.innerHTML = stav + `<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:.86em;">
        <thead><tr style="text-align:left;color:var(--text-muted);font-size:.85em;"><th style="padding:4px;">${t('autonomy_col_time')}</th><th style="padding:4px;">Host</th><th style="padding:4px;">${t('autonomy_col_action')}</th><th style="padding:4px;">${t('autonomy_col_result')}</th></tr></thead>
        <tbody>${radky}</tbody></table></div>`;
}

// ── Skupiny logu v modalnim okne ────────────────────────────────────────────
function openLogGroups() {
    const m = document.getElementById('log-groups-modal');
    if (m) m.style.display = 'flex';
}
function closeLogGroups() {
    const m = document.getElementById('log-groups-modal');
    if (m) m.style.display = 'none';
}
// Po spusteni analyzy nebo pripojeni souboru okno zmizi — vysledek je v chatu.
document.addEventListener('click', (e) => {
    const body = document.getElementById('log-groups-body');
    if (!body || !body.contains(e.target)) return;
    if (e.target.closest('.group-action-btn, .file-actions i')) setTimeout(closeLogGroups, 50);
});

// ── Rychle akce: pamatovat rozbalene skupiny ────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    let stav = {};
    try { stav = JSON.parse(localStorage.getItem('qa_groups') || '{}'); } catch (e) { stav = {}; }
    document.querySelectorAll('details.qa-group').forEach(d => {
        const k = d.dataset.qa;
        if (k in stav) d.open = !!stav[k];
        d.addEventListener('toggle', () => {
            stav[k] = d.open;
            try { localStorage.setItem('qa_groups', JSON.stringify(stav)); } catch (e) {}
        });
    });
});

// ── RT tikety: filtry tabulky (rt_view.py) ──────────────────────────────────
function _rtChip(btn) {
    btn.classList.toggle('on');
    btn.style.background = btn.classList.contains('on') ? 'rgba(255,255,255,.12)' : 'transparent';
    btn.style.fontWeight = btn.classList.contains('on') ? '700' : '';
    _rtFiltr();
}
function _rtFiltr() {
    const vyb = a => [...document.querySelectorAll(`.rt-chip.on[data-${a}]`)].map(b => b.dataset[a]);
    const q = vyb('q'), s = vyb('s');
    const txt = ((document.getElementById('rt-hledat') || {}).value || '').toLowerCase().trim();
    const nikdo = (document.getElementById('rt-jen-nikdo') || {}).checked;
    const sla = (document.getElementById('rt-jen-sla') || {}).checked;
    let n = 0, celkem = 0;
    document.querySelectorAll('.rt-row').forEach(r => {
        celkem++;
        const ok = (!q.length || q.includes(r.dataset.q)) && (!s.length || s.includes(r.dataset.s))
            && (!nikdo || r.dataset.nikdo === '1') && (!sla || r.dataset.sla === '1')
            && (!txt || r.dataset.text.includes(txt));
        r.style.display = ok ? '' : 'none';
        if (ok) n++;
    });
    const p = document.getElementById('rt-pocet');
    if (p) p.textContent = n === celkem ? '' : `${n} / ${celkem}`;
}
