/**
 * Shared Enterprise UI Shell, Theme Engine, Safe Escaping, & Auth Session Controls
 */
(function () {
  const THEME_STORAGE_KEY = 'wa_console_theme';

  function getPreferredTheme() {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_STORAGE_KEY, theme);
    const btn = document.getElementById('shell-theme-toggle');
    if (btn) {
      btn.setAttribute('aria-label', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
      btn.setAttribute('title', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
      btn.innerHTML = theme === 'dark' ? ICONS.sun : ICONS.moon;
    }
  }

  // Apply theme immediately before paint
  applyTheme(getPreferredTheme());

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeUrl(url) {
    if (!url || typeof url !== 'string') return null;
    const trimmed = url.trim();
    if (trimmed.startsWith('/')) return trimmed;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.href;
      }
      return null;
    } catch {
      return null;
    }
  }

  const ICONS = {
    brand: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg>',
    table: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/></svg>',
    dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>',
    groups: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
    rotation: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>',
    qr: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 20h1M20 14v1"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
    external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>',
    sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
    moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
    menu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>',
    logout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
    sliders: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
    docs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
  };

  function ensureToastRegion() {
    let region = document.getElementById('ui-toast-region');
    if (!region) {
      region = document.createElement('div');
      region.id = 'ui-toast-region';
      region.className = 'toast-region';
      region.setAttribute('aria-live', 'polite');
      region.setAttribute('aria-atomic', 'false');
      document.body.appendChild(region);
    }
    return region;
  }

  function toast(message, type = 'info', durationMs = 4500) {
    const region = ensureToastRegion();
    const item = document.createElement('div');
    item.className = `toast-item ${type}`;
    item.setAttribute('role', 'status');

    const text = document.createElement('div');
    text.style.flex = '1';
    text.textContent = message;

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'modal-close-btn';
    closeBtn.style.width = '24px';
    closeBtn.style.height = '24px';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => item.remove());

    item.appendChild(text);
    item.appendChild(closeBtn);
    region.appendChild(item);

    if (durationMs > 0) {
      setTimeout(() => {
        if (item.parentNode) item.remove();
      }, durationMs);
    }
  }

  let currentCsrfToken = null;
  let currentUserInfo = null;

  // Automatically inject X-CSRF-Token on same-origin mutating API calls
  const nativeFetch = window.fetch.bind(window);
  window.fetch = function csrfAwareFetch(input, init) {
    try {
      const url = typeof input === 'string' ? input : (input?.url || '');
      const method = String(init?.method || (typeof input !== 'string' && input?.method) || 'GET').toUpperCase();
      const isMutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
      const isSameOriginApi = url.startsWith('/api/') || url.startsWith(window.location.origin + '/api/');

      if (isMutating && isSameOriginApi && currentCsrfToken) {
        const headers = new Headers(init?.headers || {});
        if (!headers.has('X-CSRF-Token')) {
          headers.set('X-CSRF-Token', currentCsrfToken);
        }
        return nativeFetch(input, { ...(init || {}), headers });
      }
    } catch {
      // Fallback safely to native fetch
    }
    return nativeFetch(input, init);
  };

  async function logout() {
    try {
      const headers = {};
      if (currentCsrfToken) headers['X-CSRF-Token'] = currentCsrfToken;
      await nativeFetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin', headers });
    } catch {
      // Ignore network error and redirect to login
    }
    window.location.href = '/login';
  }

  async function loadCurrentUser() {
    try {
      const res = await nativeFetch('/api/auth/me', { credentials: 'same-origin' });
      if (!res.ok) return;
      const data = await res.json();
      if (!data.authenticated) {
        window.location.href = `/login?next=${encodeURIComponent(window.location.pathname + window.location.search)}`;
        return;
      }
      currentCsrfToken = data.csrfToken || null;
      currentUserInfo = data.user || null;

      const username = data.user?.username || 'admin';
      const role = data.user?.role || 'user';
      const nameEl = document.getElementById('shell-user-name');
      const avatarEl = document.getElementById('shell-user-avatar');
      const roleEl = document.querySelector('.sidebar-footer .user-role');
      const secLink = document.getElementById('shell-security-nav-link');
      if (nameEl) nameEl.textContent = username;
      if (avatarEl) avatarEl.textContent = username.slice(0, 2).toUpperCase();
      if (roleEl) roleEl.textContent = role === 'admin' ? 'Administrator' : 'Operator';
      if (secLink) secLink.style.display = role === 'admin' ? '' : 'none';
    } catch {
      // Ignore transient failure
    }
  }

  async function refreshTopbarStatus() {
    const indicator = document.getElementById('connection-indicator');
    const text = document.getElementById('connection-text');
    if (!indicator || !text) return;

    try {
      const res = await fetch('/api/whatsapp/status', { credentials: 'same-origin' });
      if (res.status === 401) {
        window.location.href = `/login?next=${encodeURIComponent(window.location.pathname)}`;
        return;
      }
      if (!res.ok) throw new Error('Status check failed');
      const status = await res.json();
      indicator.className = 'status-dot';

      if (status.isAuthenticated && status.isReady) {
        indicator.classList.add('connected');
        const label = status.sessionName || status.businessNumber || 'Connected';
        text.textContent = label;
      } else if (status.status === 'local_mode' || status.localMode) {
        indicator.classList.add('connecting');
        text.textContent = 'Local Mode';
      } else if (status.status === 'disconnected' || status.status === 'service_unavailable') {
        indicator.classList.add('error');
        text.textContent = status.status === 'service_unavailable' ? 'Service offline' : 'Disconnected';
      } else {
        indicator.classList.add('connecting');
        text.textContent = status.status === 'need_scan' ? 'QR scan needed' : 'Connecting…';
      }
    } catch {
      indicator.className = 'status-dot error';
      text.textContent = 'Status unavailable';
    }
  }

  function mountShell(options = {}) {
    const {
      active = 'table',
      title = 'WhatsApp Capture Console',
      subtitle = '',
      showSessionBtn = false
    } = options;

    const appRoot = document.getElementById('app-root');
    if (!appRoot) return;

    const existingContent = document.createElement('div');
    existingContent.className = 'app-content';
    while (appRoot.firstChild) {
      existingContent.appendChild(appRoot.firstChild);
    }

    const navItems = [
      { key: 'table', label: 'Message Table', href: '/table.html', icon: ICONS.table },
      { key: 'dashboard', label: 'Group Streams', href: '/dashboard.html', icon: ICONS.dashboard },
      { key: 'groups', label: 'Group Directory', href: '/group_page.html', icon: ICONS.groups },
      { key: 'rotation', label: 'Media Rotation', href: '/media_rotation.html', icon: ICONS.rotation },
      { key: 'qr', label: 'Session & QR Pairing', href: '/qr', icon: ICONS.qr },
      { key: 'how-it-works', label: 'How It Works', href: '/how-it-works', icon: ICONS.docs }
    ];

    const navLinksHtml = navItems
      .map(
        (item) => `
          <a href="${item.href}" class="nav-link-item ${active === item.key ? 'active' : ''}" ${active === item.key ? 'aria-current="page"' : ''}>
            ${item.icon}
            <span>${escapeHtml(item.label)}</span>
          </a>
        `
      )
      .join('');

    const currentTheme = getPreferredTheme();

    const shellHtml = `
      <div class="app-shell">
        <div id="shell-backdrop" class="sidebar-backdrop"></div>
        <aside id="shell-sidebar" class="app-sidebar" aria-label="Primary navigation">
          <a href="/table.html" class="sidebar-brand">
            <span class="brand-mark">${ICONS.brand}</span>
            <span class="brand-meta">
              <div class="brand-name">WA Capture</div>
              <div class="brand-sub">Wasender Operations</div>
            </span>
          </a>
          <nav class="sidebar-nav">
            <div class="nav-section-label">Workspace</div>
            ${navLinksHtml}
            <a id="shell-security-nav-link" href="/admin/security" class="nav-link-item ${active === 'security' ? 'active' : ''}" style="display:none;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              <span>Security Control</span>
            </a>
            <div class="nav-section-label">Intelligence</div>
            <a href="https://search.matrixupp.com/" target="_blank" rel="noopener noreferrer" class="nav-link-item">
              ${ICONS.search}
              <span>Advance Search</span>
              ${ICONS.external}
            </a>
          </nav>
          <div class="sidebar-footer">
            <div class="user-chip">
              <div id="shell-user-avatar" class="user-avatar">AD</div>
              <div class="user-details">
                <div id="shell-user-name" class="user-name">admin</div>
                <div class="user-role">Operator</div>
              </div>
            </div>
            <button type="button" id="shell-logout-btn" class="icon-btn" title="Sign out" aria-label="Sign out">
              ${ICONS.logout}
            </button>
          </div>
        </aside>
        <div class="app-main">
          <header class="app-topbar">
            <div class="topbar-left">
              <button type="button" id="shell-menu-btn" class="mobile-menu-btn" aria-label="Open navigation menu" aria-expanded="false" aria-controls="shell-sidebar">
                ${ICONS.menu}
              </button>
              <div class="topbar-heading">
                <h1 class="topbar-title">${escapeHtml(title)}</h1>
                ${subtitle ? `<p class="topbar-subtitle">${escapeHtml(subtitle)}</p>` : ''}
              </div>
            </div>
            <div class="topbar-actions">
              ${
                showSessionBtn
                  ? `<button type="button" class="connection-pill" id="shell-connection-pill" onclick="if(typeof showSessionControls==='function'){showSessionControls();}">
                      <span class="status-dot" id="connection-indicator"></span>
                      <span id="connection-text">Checking…</span>
                     </button>
                     <button type="button" class="btn btn-secondary btn-sm" onclick="if(typeof showSessionControls==='function'){showSessionControls();}">
                      ${ICONS.sliders}
                      <span class="conn-label-extra">Session</span>
                     </button>`
                  : `<a href="/qr" class="connection-pill" id="shell-connection-pill" title="View WhatsApp connection & QR status">
                      <span class="status-dot" id="connection-indicator"></span>
                      <span id="connection-text">Checking…</span>
                     </a>`
              }
              <button type="button" id="shell-alert-btn" class="btn btn-secondary btn-sm" title="Test WaSender disconnect alerts" aria-label="Test Alert Service">
                ${ICONS.bell}
                <span class="conn-label-extra">Test Alert</span>
              </button>
              <button type="button" id="shell-theme-toggle" class="icon-btn" aria-label="Toggle color theme" title="Toggle color theme">
                ${currentTheme === 'dark' ? ICONS.sun : ICONS.moon}
              </button>
            </div>
          </header>
        </div>
      </div>
    `;

    appRoot.innerHTML = shellHtml;
    const appMain = appRoot.querySelector('.app-main');
    appMain.appendChild(existingContent);

    // Wire shell controls
    const themeBtn = document.getElementById('shell-theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(next);
      });
    }

    const logoutBtn = document.getElementById('shell-logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', logout);
    }

    const alertBtn = document.getElementById('shell-alert-btn');
    if (alertBtn) {
      alertBtn.addEventListener('click', openAlertModal);
    }

    const menuBtn = document.getElementById('shell-menu-btn');
    const sidebar = document.getElementById('shell-sidebar');
    const backdrop = document.getElementById('shell-backdrop');

    function setDrawer(open) {
      if (!sidebar || !backdrop || !menuBtn) return;
      sidebar.classList.toggle('open', open);
      backdrop.classList.toggle('open', open);
      menuBtn.setAttribute('aria-expanded', String(open));
    }

    if (menuBtn) menuBtn.addEventListener('click', () => setDrawer(!sidebar.classList.contains('open')));
    if (backdrop) backdrop.addEventListener('click', () => setDrawer(false));
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (sidebar && sidebar.classList.contains('open')) {
          setDrawer(false);
        }
        closeAlertModal();
      }
    });

    loadCurrentUser();
    if (!showSessionBtn && active !== 'qr') {
      refreshTopbarStatus();
    }
  }

  function ensureAlertModal() {
    if (document.getElementById('shell-alert-modal')) return;

    const modal = document.createElement('div');
    modal.id = 'shell-alert-modal';
    modal.className = 'modal-backdrop';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-labelledby', 'shell-alert-modal-title');

    modal.innerHTML = `
      <div class="modal-panel" style="max-width: 560px;">
        <div class="modal-header">
          <h3 id="shell-alert-modal-title">WaSender Alert Service &amp; Live Test</h3>
          <button type="button" id="shell-alert-close-btn" class="modal-close-btn" aria-label="Close alert tester">&times;</button>
        </div>
        <div class="modal-body" style="display: grid; gap: 16px;">
          <div id="shell-alert-status-box" class="session-info-display">Loading alert monitor status…</div>

          <div style="display: grid; gap: 12px;">
            <div>
              <label for="shell-alert-priority" style="display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; color: var(--text-secondary);">Alert Priority</label>
              <select id="shell-alert-priority" class="select">
                <option value="high" selected>high (Disconnect / QR Needed)</option>
                <option value="critical">critical (Auth Failure / Logged Out)</option>
                <option value="medium">medium (Warning)</option>
                <option value="low">low (Recovery / Info)</option>
              </select>
            </div>
            <div>
              <label for="shell-alert-message" style="display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; color: var(--text-secondary);">Test Message</label>
              <input id="shell-alert-message" type="text" class="input" value="Test alert from WA Capture Console: WaSender disconnect alert service is working.">
            </div>
          </div>

          <div id="shell-alert-result" style="display: none; padding: 11px 13px; border-radius: var(--radius-sm); font-size: 0.86rem; border: 1px solid transparent;"></div>

          <div style="display: flex; flex-wrap: wrap; gap: 10px; justify-content: flex-end;">
            <button type="button" id="shell-alert-refresh-btn" class="btn btn-secondary btn-sm">Refresh Status</button>
            <button type="button" id="shell-alert-sim-btn" class="btn btn-danger btn-sm">Simulate Disconnect</button>
            <button type="button" id="shell-alert-send-btn" class="btn btn-primary btn-sm">Send Test Alert</button>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(modal);

    document.getElementById('shell-alert-close-btn').addEventListener('click', closeAlertModal);
    document.getElementById('shell-alert-refresh-btn').addEventListener('click', loadAlertMonitorStatus);
    document.getElementById('shell-alert-send-btn').addEventListener('click', () => {
      const priority = document.getElementById('shell-alert-priority').value;
      const message = document.getElementById('shell-alert-message').value.trim();
      triggerAlertTest(priority, message);
    });
    document.getElementById('shell-alert-sim-btn').addEventListener('click', () => {
      triggerAlertTest('critical', '[WhatsApp / WaSender] Simulated disconnect alert: session went down (test check).');
    });

    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeAlertModal();
    });
  }

  function openAlertModal() {
    ensureAlertModal();
    const modal = document.getElementById('shell-alert-modal');
    if (modal) {
      modal.classList.add('open');
      loadAlertMonitorStatus();
    }
  }

  function closeAlertModal() {
    const modal = document.getElementById('shell-alert-modal');
    if (modal) modal.classList.remove('open');
  }

  async function loadAlertMonitorStatus() {
    const box = document.getElementById('shell-alert-status-box');
    if (!box) return;
    box.textContent = 'Loading alert monitor status…';

    try {
      const res = await fetch('/api/alerts/status', { credentials: 'same-origin' });
      const data = await res.json();
      if (!res.ok || !data.success) {
        box.textContent = data.error || 'Failed to load alert monitor status';
        return;
      }

      const m = data.alertMonitor || {};
      box.textContent = [
        `Monitor Running: ${m.isRunning ? 'Yes' : 'No'} (Enabled: ${m.enabled ? 'Yes' : 'No'})`,
        `Endpoint: ${m.webhookUrl || 'Not set'}`,
        `Service Name: ${m.alertServiceName || 'matrix'}`,
        `WaSender Session: ${m.sessionName || 'unknown'} (Status: ${m.lastStatus || 'unknown'})`,
        `Local Offline Mode: ${m.localOfflineMode ? 'Yes (polling paused)' : 'No (live polling active)'}`,
        `Last Check: ${m.lastCheckAt ? new Date(m.lastCheckAt).toLocaleString() : 'Not run yet'}`,
        `Last Alert Sent: ${m.lastAlertAt ? new Date(m.lastAlertAt).toLocaleString() : 'None'}`,
        m.lastError ? `Last Error: ${m.lastError}` : 'Last Error: None'
      ].join('\n');
    } catch (err) {
      box.textContent = 'Error loading alert status: ' + err.message;
    }
  }

  async function triggerAlertTest(priority, message) {
    const sendBtn = document.getElementById('shell-alert-send-btn');
    const simBtn = document.getElementById('shell-alert-sim-btn');
    const resultBox = document.getElementById('shell-alert-result');

    if (sendBtn) sendBtn.disabled = true;
    if (simBtn) simBtn.disabled = true;
    if (resultBox) {
      resultBox.style.display = 'block';
      resultBox.style.background = 'var(--info-soft)';
      resultBox.style.borderColor = 'var(--info-border)';
      resultBox.style.color = 'var(--info)';
      resultBox.textContent = 'Sending alert to AlertOps endpoint…';
    }

    try {
      const res = await fetch('/api/alerts/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ priority, message })
      });
      const data = await res.json();

      if (!res.ok || !data.success) {
        throw new Error(data.error || 'Alert delivery failed');
      }

      if (resultBox) {
        resultBox.style.background = 'var(--success-soft)';
        resultBox.style.borderColor = 'var(--success-border)';
        resultBox.style.color = 'var(--success)';
        resultBox.textContent = `Success: ${data.message}`;
      }
      toast('Alert delivered successfully!', 'success');
      loadAlertMonitorStatus();
    } catch (err) {
      if (resultBox) {
        resultBox.style.background = 'var(--danger-soft)';
        resultBox.style.borderColor = 'var(--danger-border)';
        resultBox.style.color = 'var(--danger)';
        resultBox.textContent = `Failed: ${err.message}`;
      }
      toast('Alert delivery failed: ' + err.message, 'error');
    } finally {
      if (sendBtn) sendBtn.disabled = false;
      if (simBtn) simBtn.disabled = false;
    }
  }

  window.uiShell = {
    escapeHtml,
    safeUrl,
    toast,
    applyTheme,
    toggleTheme: () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      applyTheme(next);
    },
    logout,
    mountShell,
    refreshTopbarStatus,
    openAlertModal,
    getCsrfToken: () => currentCsrfToken,
    getCurrentUser: () => currentUserInfo,
    ICONS
  };
})();
