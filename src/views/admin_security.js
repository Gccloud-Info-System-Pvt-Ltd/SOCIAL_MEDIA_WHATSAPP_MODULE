/**
 * Client-side controller for /admin/security.
 * Zero inline HTML handlers; escapes all dynamic data; sends X-CSRF-Token via ui-shell / explicit headers.
 */
(function () {
  if (!window.uiShell) return;

  window.uiShell.mountShell({
    active: 'security',
    title: 'Security Control Center',
    subtitle: 'Manage IP access, users, API keys, endpoints, rate limits, and audit logs'
  });

  const { escapeHtml, toast } = window.uiShell;
  let csrfToken = null;
  let csrfPromise = null;
  let ipControlEnabled = true;
  let cachedUsers = [];
  let cachedKeys = [];
  let confirmCallback = null;
  let editLimitsTarget = null;

  async function ensureCsrfToken() {
    if (csrfToken) return csrfToken;
    csrfToken = window.uiShell.getCsrfToken();
    if (csrfToken) return csrfToken;
    if (!csrfPromise) {
      csrfPromise = fetch('/api/auth/me', { credentials: 'same-origin' })
        .then((r) => r.json())
        .then((me) => {
          csrfToken = me.csrfToken || '';
          return csrfToken;
        })
        .catch(() => '')
        .finally(() => {
          csrfPromise = null;
        });
    }
    return csrfPromise;
  }

  async function api(url, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const isMutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    const headers = {
      'Content-Type': 'application/json',
      ...(options.headers || {})
    };
    if (isMutating) {
      headers['X-CSRF-Token'] = (await ensureCsrfToken()) || '';
    }

    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      if (data.code === 'MFA_REQUIRED' || data.code === 'UNAUTHENTICATED') {
        window.location.href = '/login?next=/admin/security';
        throw new Error(data.error || 'Redirecting to login');
      }
    }
    if (!res.ok || data.success === false) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function statusBadge(status) {
    const s = String(status || '').toLowerCase();
    if (s === 'allowed' || s === 'active' || s === 'enabled' || s === 'yes') {
      return `<span class="sec-badge sec-badge-green">${escapeHtml(s)}</span>`;
    }
    if (s === 'hold' || s === 'pending') {
      return `<span class="sec-badge sec-badge-yellow">${escapeHtml(s)}</span>`;
    }
    if (s === 'blocked' || s === 'revoked' || s === 'disabled') {
      return `<span class="sec-badge sec-badge-red">${escapeHtml(s)}</span>`;
    }
    return `<span class="sec-badge sec-badge-neutral">${escapeHtml(s)}</span>`;
  }

  function openConfirm(title, message, onConfirm) {
    document.getElementById('sec-confirm-title').textContent = title;
    document.getElementById('sec-confirm-message').textContent = message;
    document.getElementById('sec-confirm-reason').value = '';
    confirmCallback = onConfirm;
    document.getElementById('sec-confirm-backdrop').classList.add('open');
  }

  function closeConfirm() {
    confirmCallback = null;
    document.getElementById('sec-confirm-backdrop').classList.remove('open');
  }

  document.getElementById('sec-confirm-cancel').addEventListener('click', closeConfirm);
  document.getElementById('sec-confirm-ok').addEventListener('click', async () => {
    const reason = document.getElementById('sec-confirm-reason').value.trim();
    const cb = confirmCallback;
    closeConfirm();
    if (cb) {
      try {
        await cb(reason);
      } catch (err) {
        toast(err.message, 'error');
      }
    }
  });

  // Tab switching
  document.querySelectorAll('.sec-tab').forEach((tabBtn) => {
    tabBtn.addEventListener('click', () => {
      document.querySelectorAll('.sec-tab').forEach((t) => t.classList.remove('active'));
      document.querySelectorAll('.sec-panel').forEach((p) => p.classList.remove('active'));
      tabBtn.classList.add('active');
      const target = document.getElementById(`panel-${tabBtn.dataset.tab}`);
      if (target) target.classList.add('active');
    });
  });

  function renderConnectedNow(list) {
    const tbody = document.getElementById('connected-tbody');
    if (!list || list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">No active clients in the last 5 minutes.</td></tr>';
      return;
    }
    tbody.innerHTML = list
      .map((row) => `
        <tr>
          <td><code>${escapeHtml(row.ip)}</code></td>
          <td>${escapeHtml(row.username || 'Anonymous')}</td>
          <td>${escapeHtml(`${row.device || '-'} / ${row.browser || '-'} / ${row.os || '-'}`)}</td>
          <td><code>${escapeHtml(row.last_endpoint || '/')}</code></td>
          <td><strong>${escapeHtml(String(row.request_count || 0))}</strong></td>
          <td>${escapeHtml(row.last_seen || '')}</td>
        </tr>
      `)
      .join('');
    document.getElementById('connected-updated-at').textContent = `Updated ${new Date().toLocaleTimeString()} (10s auto-refresh)`;
  }

  function renderOverview(data) {
    const ov = data.overview || {};
    document.getElementById('sec-current-ip').textContent = data.currentIp || '-';
    document.getElementById('sec-current-user').textContent = data.currentUser?.username || 'admin';
    document.getElementById('kpi-connected').textContent = String(ov.connectedNow ?? 0);
    document.getElementById('kpi-requests').textContent = String(ov.requestsToday ?? 0);
    document.getElementById('kpi-blocked').textContent = String(ov.blockedToday ?? 0);
    document.getElementById('kpi-failed-logins').textContent = String(ov.failedLoginsToday ?? 0);
    document.getElementById('kpi-pending-ips').textContent = String(ov.pendingIps ?? 0);

    ipControlEnabled = Boolean(ov.ipControlEnabled);
    const toggleBtn = document.getElementById('btn-toggle-ip-control');
    toggleBtn.textContent = `IP Control: ${ipControlEnabled ? 'ON' : 'OFF'}`;
    toggleBtn.className = `sec-btn ${ipControlEnabled ? 'sec-btn-green' : 'sec-btn-yellow'}`;

    document.getElementById('setting-retention').value = String(ov.logRetentionDays || 30);
    renderConnectedNow(data.connectedNow || []);
  }

  function renderIpsAndPublic(ipRules, publicEndpoints) {
    const ipTbody = document.getElementById('ips-tbody');
    ipTbody.innerHTML = (ipRules || [])
      .map((r) => `
        <tr>
          <td><code>${escapeHtml(r.cidr_or_ip)}</code></td>
          <td>${statusBadge(r.status)}</td>
          <td class="wrap">${escapeHtml(r.label || '-')}</td>
          <td>${escapeHtml(r.rate_limit_per_min ? `${r.rate_limit_per_min}/m` : 'Default')}</td>
          <td>${escapeHtml(r.last_seen_at || r.updated_at || '-')}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn sec-btn-green" data-ip-action="allowed" data-ip-id="${r.id}" data-ip-val="${escapeHtml(r.cidr_or_ip)}">Allow</button>
              <button type="button" class="sec-btn sec-btn-yellow" data-ip-action="hold" data-ip-id="${r.id}" data-ip-val="${escapeHtml(r.cidr_or_ip)}">Hold</button>
              <button type="button" class="sec-btn sec-btn-red" data-ip-action="blocked" data-ip-id="${r.id}" data-ip-val="${escapeHtml(r.cidr_or_ip)}">Block</button>
              <button type="button" class="sec-btn" data-ip-delete="${r.id}" data-ip-val="${escapeHtml(r.cidr_or_ip)}">Delete</button>
            </div>
          </td>
        </tr>
      `)
      .join('');

    const pubTbody = document.getElementById('public-ep-tbody');
    pubTbody.innerHTML = (publicEndpoints || [])
      .map((p) => `
        <tr>
          <td><code>${escapeHtml(p.method)}</code></td>
          <td><code>${escapeHtml(p.path_pattern)}</code></td>
          <td class="wrap">${escapeHtml(p.description || '-')}</td>
          <td>${statusBadge(p.enabled ? 'enabled' : 'disabled')}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn" data-pub-toggle="${p.id}" data-pub-next="${p.enabled ? '0' : '1'}">${p.enabled ? 'Disable' : 'Enable'}</button>
              <button type="button" class="sec-btn sec-btn-red" data-pub-delete="${p.id}" data-pub-path="${escapeHtml(p.path_pattern)}">Remove</button>
            </div>
          </td>
        </tr>
      `)
      .join('');
  }

  function renderUsersAndKeys(users, apiKeys) {
    cachedUsers = users || [];
    cachedKeys = apiKeys || [];

    const keyUserSel = document.getElementById('key-user-select');
    keyUserSel.innerHTML = cachedUsers
      .map((u) => `<option value="${u.id}">${escapeHtml(u.username)} (${escapeHtml(u.role)})</option>`)
      .join('');

    const usersTbody = document.getElementById('users-tbody');
    usersTbody.innerHTML = cachedUsers
      .map((u) => `
        <tr>
          <td><strong>${escapeHtml(u.username)}</strong></td>
          <td>${escapeHtml(u.role)}</td>
          <td>${statusBadge(u.status)}</td>
          <td>${u.mfa_enabled ? statusBadge('enabled') : statusBadge(u.mfa_required ? 'pending' : 'disabled')}</td>
          <td>${escapeHtml(u.rate_limit_per_min ? `${u.rate_limit_per_min}/m` : 'Default')}</td>
          <td class="wrap">${escapeHtml((u.access_start_at || 'Any') + ' -> ' + (u.access_end_at || 'Any'))}</td>
          <td>${escapeHtml(String(u.active_sessions || 0))}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn sec-btn-green" data-user-status="active" data-user-id="${u.id}" data-user-name="${escapeHtml(u.username)}">Resume/Grant</button>
              <button type="button" class="sec-btn sec-btn-yellow" data-user-status="hold" data-user-id="${u.id}" data-user-name="${escapeHtml(u.username)}">Hold</button>
              <button type="button" class="sec-btn sec-btn-red" data-user-status="revoked" data-user-id="${u.id}" data-user-name="${escapeHtml(u.username)}">Revoke</button>
              <button type="button" class="sec-btn" data-user-limits="${u.id}">Edit Limits</button>
              <button type="button" class="sec-btn" data-user-endsess="${u.id}" data-user-name="${escapeHtml(u.username)}">End Sessions</button>
              <button type="button" class="sec-btn" data-user-resetmfa="${u.id}" data-user-name="${escapeHtml(u.username)}">Reset MFA</button>
            </div>
          </td>
        </tr>
      `)
      .join('');

    const keysTbody = document.getElementById('keys-tbody');
    keysTbody.innerHTML = cachedKeys
      .map((k) => `
        <tr>
          <td><code>${escapeHtml(k.key_id)}</code></td>
          <td>${escapeHtml(k.name)}</td>
          <td>${escapeHtml(k.username)}</td>
          <td>${statusBadge(k.status)}</td>
          <td>${escapeHtml(k.rate_limit_per_min ? `${k.rate_limit_per_min}/m` : 'Default')}</td>
          <td>${escapeHtml(k.last_used_at || 'Never')}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn sec-btn-green" data-key-status="active" data-key-id="${escapeHtml(k.key_id)}">Resume/Grant</button>
              <button type="button" class="sec-btn sec-btn-yellow" data-key-status="hold" data-key-id="${escapeHtml(k.key_id)}">Hold</button>
              <button type="button" class="sec-btn sec-btn-red" data-key-status="revoked" data-key-id="${escapeHtml(k.key_id)}">Revoke</button>
              <button type="button" class="sec-btn" data-key-limits="${escapeHtml(k.key_id)}">Edit Limits</button>
            </div>
          </td>
        </tr>
      `)
      .join('');

    syncEndpointSubjectOptions();
  }

  function syncEndpointSubjectOptions() {
    const scope = document.getElementById('ep-subject-type').value;
    const sel = document.getElementById('ep-subject-id');
    if (scope === 'all') {
      sel.innerHTML = '<option value="0">Everyone (all)</option>';
    } else if (scope === 'user') {
      sel.innerHTML = cachedUsers.map((u) => `<option value="${u.id}">${escapeHtml(u.username)} (#${u.id})</option>`).join('');
    } else {
      sel.innerHTML = cachedKeys.map((k) => `<option value="${k.id}">${escapeHtml(k.name)} (${escapeHtml(k.key_id)})</option>`).join('');
    }
  }

  document.getElementById('ep-subject-type').addEventListener('change', syncEndpointSubjectOptions);

  function renderEndpoints(data) {
    const dl = document.getElementById('known-endpoints-datalist');
    dl.innerHTML = (data.discovered || [])
      .map((item) => {
        const pathOnly = item.includes(' ') ? item.split(' ').slice(1).join(' ') : item;
        return `<option value="${escapeHtml(pathOnly)}">${escapeHtml(item)}</option>`;
      })
      .join('');

    const rulesTbody = document.getElementById('ep-rules-tbody');
    rulesTbody.innerHTML = (data.rules || [])
      .map((r) => `
        <tr>
          <td><code>${escapeHtml(r.method)} ${escapeHtml(r.endpoint_pattern)}</code></td>
          <td>${escapeHtml(r.subject_type === 'all' ? 'Everyone' : `${r.subject_type} #${r.subject_id}`)}</td>
          <td>${statusBadge(r.status)}</td>
          <td>${escapeHtml(r.rate_limit_per_min ? `${r.rate_limit_per_min}/m` : 'Default')}</td>
          <td class="wrap">${escapeHtml(r.reason || '-')}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn sec-btn-red" data-ep-del="${r.id}">Delete</button>
            </div>
          </td>
        </tr>
      `)
      .join('');

    const usageTbody = document.getElementById('ep-usage-tbody');
    const rows = (data.usage || []).length > 0
      ? data.usage.map((u) => ({ endpoint: u.endpoint, method: u.method, hits: u.hits, users: u.users }))
      : (data.discovered || []).map((item) => {
          const parts = item.split(' ');
          return { method: parts[0] || '*', endpoint: parts[1] || item, hits: 0, users: '-' };
        });

    usageTbody.innerHTML = rows
      .map((u) => `
        <tr>
          <td><code>${escapeHtml(u.method)} ${escapeHtml(u.endpoint)}</code></td>
          <td>${escapeHtml(String(u.hits || 0))}</td>
          <td class="wrap">${escapeHtml(u.users || '-')}</td>
          <td>
            <div class="sec-actions">
              <button type="button" class="sec-btn sec-btn-yellow" data-ep-quick="hold" data-ep-path="${escapeHtml(u.endpoint)}" data-ep-method="${escapeHtml(u.method)}">Hold All</button>
              <button type="button" class="sec-btn sec-btn-red" data-ep-quick="revoked" data-ep-path="${escapeHtml(u.endpoint)}" data-ep-method="${escapeHtml(u.method)}">Revoke All</button>
              <button type="button" class="sec-btn sec-btn-green" data-ep-quick="active" data-ep-path="${escapeHtml(u.endpoint)}" data-ep-method="${escapeHtml(u.method)}">Grant All</button>
            </div>
          </td>
        </tr>
      `)
      .join('');
  }

  function renderRateLimits(rules) {
    const tbody = document.getElementById('rl-tbody');
    tbody.innerHTML = (rules || [])
      .map((r) => `
        <tr>
          <td>${escapeHtml(r.scope_type)}</td>
          <td><code>${escapeHtml(r.scope_value)}</code></td>
          <td><strong>${escapeHtml(String(r.max_requests))}</strong></td>
          <td>${escapeHtml(r.updated_at || '')}</td>
          <td>
            ${r.scope_type === 'global' && r.scope_value === '*'
              ? '<span style="font-size:12px;color:var(--text-muted);">Global baseline</span>'
              : `<button type="button" class="sec-btn sec-btn-red" data-rl-del="${r.id}">Delete</button>`}
          </td>
        </tr>
      `)
      .join('');
  }

  function renderLogs(logs) {
    const tbody = document.getElementById('logs-tbody');
    tbody.innerHTML = (logs || [])
      .map((l) => `
        <tr>
          <td>${escapeHtml(l.created_at)}</td>
          <td>${escapeHtml(l.username || '-')}</td>
          <td><code>${escapeHtml(l.api_key_id || '-')}</code></td>
          <td><code>${escapeHtml(l.ip)}</code></td>
          <td><code>${escapeHtml(l.method)} ${escapeHtml(l.endpoint)}</code></td>
          <td>${statusBadge(l.status_code < 400 ? 'active' : l.status_code === 429 ? 'hold' : 'blocked')} <span>${escapeHtml(String(l.status_code))}</span></td>
          <td>${escapeHtml(String(l.response_time_ms))}</td>
          <td>${escapeHtml(`${l.browser} / ${l.os} / ${l.device}`)}</td>
          <td>${escapeHtml(l.result)}</td>
        </tr>
      `)
      .join('');
  }

  function renderHistory(history) {
    const tbody = document.getElementById('history-tbody');
    tbody.innerHTML = (history || [])
      .map((h) => `
        <tr>
          <td>${escapeHtml(h.created_at)}</td>
          <td><strong>${escapeHtml(h.admin_username)}</strong></td>
          <td><code>${escapeHtml(h.action)}</code></td>
          <td>${escapeHtml(`${h.target_type}:${h.target_id || '-'}`)}</td>
          <td class="wrap">${escapeHtml(h.reason || '-')}</td>
          <td class="wrap"><code>${escapeHtml(h.details_json || '-')}</code></td>
          <td><code>${escapeHtml(h.ip || '-')}</code></td>
        </tr>
      `)
      .join('');
  }

  async function loadLogs() {
    const q = new URLSearchParams({
      user: document.getElementById('log-user').value.trim(),
      ip: document.getElementById('log-ip').value.trim(),
      endpoint: document.getElementById('log-endpoint').value.trim(),
      status: document.getElementById('log-status').value.trim(),
      date: document.getElementById('log-date').value.trim(),
      limit: '150'
    });
    const data = await api(`/api/admin/security/logs?${q.toString()}`);
    renderLogs(data.logs || []);
  }

  async function refreshAll() {
    const q = new URLSearchParams({
      user: document.getElementById('log-user').value.trim(),
      ip: document.getElementById('log-ip').value.trim(),
      endpoint: document.getElementById('log-endpoint').value.trim(),
      status: document.getElementById('log-status').value.trim(),
      date: document.getElementById('log-date').value.trim()
    });
    const data = await api(`/api/admin/security/bootstrap?${q.toString()}`);
    if (data.csrfToken) csrfToken = data.csrfToken;
    renderOverview(data);
    renderIpsAndPublic(data.ipRules || [], data.publicEndpoints || []);
    renderUsersAndKeys(data.users || [], data.apiKeys || []);
    renderEndpoints(data.endpoints || {});
    renderRateLimits(data.rateLimitRules || []);
    renderLogs(data.logs || []);
    renderHistory(data.history || []);
  }

  // Banner & global actions
  document.getElementById('btn-refresh-all').addEventListener('click', () => {
    refreshAll().then(() => toast('Security console refreshed', 'success')).catch((e) => toast(e.message, 'error'));
  });

  document.getElementById('btn-allow-my-ip').addEventListener('click', async () => {
    try {
      await api('/api/admin/security/ips/allow-current', { method: 'POST', body: '{}' });
      toast('Your current IP is explicitly Allowed', 'success');
      await refreshAll();
    } catch (e) {
      toast(e.message, 'error');
    }
  });

  document.getElementById('btn-toggle-ip-control').addEventListener('click', async () => {
    const nextState = !ipControlEnabled;
    try {
      await api('/api/admin/security/settings', {
        method: 'PATCH',
        body: JSON.stringify({ ipControlEnabled: nextState })
      });
      toast(`IP Control turned ${nextState ? 'ON' : 'OFF'}`, 'success');
      await refreshAll();
    } catch (e) {
      toast(e.message, 'error');
    }
  });

  // Forms
  document.getElementById('form-add-ip').addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('ip-status').value;
    const payload = {
      cidrOrIp: document.getElementById('ip-input').value.trim(),
      status,
      label: document.getElementById('ip-label').value.trim(),
      rateLimitPerMin: document.getElementById('ip-rate-limit').value || null,
      reason: document.getElementById('ip-reason').value.trim()
    };
    const execute = async () => {
      await api('/api/admin/security/ips', { method: 'POST', body: JSON.stringify(payload) });
      e.target.reset();
      toast('IP rule saved', 'success');
      await refreshAll();
    };
    if (status === 'blocked') {
      openConfirm('Block IP Address', `Block ${payload.cidrOrIp}? All traffic from this IP will get HTTP 403.`, async (r) => {
        if (r) payload.reason = r;
        await execute();
      });
    } else {
      try { await execute(); } catch (err) { toast(err.message, 'error'); }
    }
  });

  document.getElementById('form-add-public-ep').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/security/public-endpoints', {
        method: 'POST',
        body: JSON.stringify({
          method: document.getElementById('pub-ep-method').value,
          pathPattern: document.getElementById('pub-ep-path').value.trim(),
          description: document.getElementById('pub-ep-desc').value.trim(),
          enabled: true
        })
      });
      e.target.reset();
      toast('Public endpoint saved', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('form-create-user').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/security/users', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('new-user-name').value.trim(),
          password: document.getElementById('new-user-pass').value,
          role: document.getElementById('new-user-role').value,
          rateLimitPerMin: document.getElementById('new-user-rate').value || null,
          accessStartAt: document.getElementById('new-user-start').value || null,
          accessEndAt: document.getElementById('new-user-end').value || null,
          reason: 'Created via Security Console'
        })
      });
      e.target.reset();
      toast('User created cleanly', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('form-create-key').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/admin/security/api-keys', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('key-name').value.trim(),
          userId: document.getElementById('key-user-select').value,
          rateLimitPerMin: document.getElementById('key-rate').value || null,
          accessEndAt: document.getElementById('key-end').value || null,
          reason: 'Created via Security Console'
        })
      });
      e.target.reset();
      const box = document.getElementById('api-key-reveal-box');
      box.style.display = 'block';
      box.textContent = `Copy this API key now (shown once): ${data.apiKey}`;
      toast('API key generated', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('form-ep-rule').addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('ep-status').value;
    const payload = {
      method: document.getElementById('ep-method').value,
      endpointPattern: document.getElementById('ep-pattern').value.trim(),
      subjectType: document.getElementById('ep-subject-type').value,
      subjectId: document.getElementById('ep-subject-id').value,
      status,
      rateLimitPerMin: document.getElementById('ep-rate').value || null,
      reason: document.getElementById('ep-reason').value.trim()
    };
    const execute = async () => {
      await api('/api/admin/security/endpoints/rules', { method: 'POST', body: JSON.stringify(payload) });
      e.target.reset();
      syncEndpointSubjectOptions();
      toast('Endpoint rule applied immediately', 'success');
      await refreshAll();
    };
    if (status === 'revoked') {
      openConfirm('Revoke Endpoint Access', `Revoke ${payload.method} ${payload.endpointPattern}?`, async (r) => {
        if (r) payload.reason = r;
        await execute();
      });
    } else {
      try { await execute(); } catch (err) { toast(err.message, 'error'); }
    }
  });

  document.getElementById('form-rate-limit').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/security/rate-limits', {
        method: 'POST',
        body: JSON.stringify({
          scopeType: document.getElementById('rl-scope').value,
          scopeValue: document.getElementById('rl-value').value.trim(),
          maxRequests: document.getElementById('rl-max').value,
          reason: document.getElementById('rl-reason').value.trim()
        })
      });
      toast('Rate limit rule saved', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('form-settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/security/settings', {
        method: 'PATCH',
        body: JSON.stringify({ logRetentionDays: document.getElementById('setting-retention').value })
      });
      toast('Log retention updated', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('form-log-filter').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await loadLogs(); } catch (err) { toast(err.message, 'error'); }
  });

  // Event delegation for row action buttons
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;

    try {
      if (btn.dataset.ipAction) {
        const status = btn.dataset.ipAction;
        const id = btn.dataset.ipId;
        const ipVal = btn.dataset.ipVal;
        const run = async (reason = '') => {
          await api(`/api/admin/security/ips/${id}`, { method: 'PATCH', body: JSON.stringify({ status, reason }) });
          toast(`IP ${ipVal} marked ${status}`, 'success');
          await refreshAll();
        };
        if (status === 'blocked') {
          openConfirm('Confirm Block IP', `Block IP rule "${ipVal}"? Existing & new traffic from it will fail with HTTP 403.`, run);
        } else {
          await run('Admin action');
        }
      } else if (btn.dataset.ipDelete) {
        const id = btn.dataset.ipDelete;
        await api(`/api/admin/security/ips/${id}`, { method: 'DELETE' });
        toast('IP rule removed', 'success');
        await refreshAll();
      } else if (btn.dataset.pubToggle) {
        await api(`/api/admin/security/public-endpoints/${btn.dataset.pubToggle}`, {
          method: 'PATCH',
          body: JSON.stringify({ enabled: btn.dataset.pubNext === '1' })
        });
        toast('Public endpoint updated', 'success');
        await refreshAll();
      } else if (btn.dataset.pubDelete) {
        await api(`/api/admin/security/public-endpoints/${btn.dataset.pubDelete}`, { method: 'DELETE' });
        toast('Public endpoint removed', 'success');
        await refreshAll();
      } else if (btn.dataset.userStatus) {
        const status = btn.dataset.userStatus;
        const id = btn.dataset.userId;
        const uname = btn.dataset.userName;
        const run = async (reason = '') => {
          await api(`/api/admin/security/users/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status, reason }) });
          toast(`User ${uname} marked ${status}`, 'success');
          await refreshAll();
        };
        if (status === 'revoked') {
          openConfirm('Revoke User Access', `Revoke account "${uname}" and immediately end active sessions?`, run);
        } else {
          await run('Admin action');
        }
      } else if (btn.dataset.userEndsess) {
        await api(`/api/admin/security/users/${btn.dataset.userEndsess}/end-sessions`, { method: 'POST', body: '{}' });
        toast(`Ended sessions for ${btn.dataset.userName}`, 'success');
        await refreshAll();
      } else if (btn.dataset.userResetmfa) {
        openConfirm('Reset User MFA', `Reset TOTP MFA & backup codes for "${btn.dataset.userName}"?`, async (reason) => {
          await api(`/api/admin/security/users/${btn.dataset.userResetmfa}/reset-mfa`, {
            method: 'POST',
            body: JSON.stringify({ reason })
          });
          toast(`MFA reset for ${btn.dataset.userName}`, 'success');
          await refreshAll();
        });
      } else if (btn.dataset.keyStatus) {
        const status = btn.dataset.keyStatus;
        const keyId = btn.dataset.keyId;
        const run = async (reason = '') => {
          await api(`/api/admin/security/api-keys/${encodeURIComponent(keyId)}/status`, {
            method: 'PATCH',
            body: JSON.stringify({ status, reason })
          });
          toast(`API key ${keyId} marked ${status}`, 'success');
          await refreshAll();
        };
        if (status === 'revoked') {
          openConfirm('Revoke API Key', `Revoke API key "${keyId}"? This takes effect on the very next request.`, run);
        } else {
          await run('Admin action');
        }
      } else if (btn.dataset.epDel) {
        await api(`/api/admin/security/endpoints/rules/${btn.dataset.epDel}`, { method: 'DELETE' });
        toast('Endpoint rule deleted', 'success');
        await refreshAll();
      } else if (btn.dataset.epQuick) {
        const status = btn.dataset.epQuick;
        const epPath = btn.dataset.epPath;
        const epMethod = btn.dataset.epMethod || '*';
        const run = async (reason = '') => {
          await api('/api/admin/security/endpoints/rules', {
            method: 'POST',
            body: JSON.stringify({ method: epMethod, endpointPattern: epPath, subjectType: 'all', subjectId: 0, status, reason })
          });
          toast(`${epMethod} ${epPath} set to ${status}`, 'success');
          await refreshAll();
        };
        if (status === 'revoked') {
          openConfirm('Revoke Endpoint for Everyone', `Revoke ${epMethod} ${epPath} for all users?`, run);
        } else {
          await run('Quick endpoint control');
        }
      } else if (btn.dataset.rlDel) {
        await api(`/api/admin/security/rate-limits/${btn.dataset.rlDel}`, { method: 'DELETE' });
        toast('Rate limit rule deleted', 'success');
        await refreshAll();
      } else if (btn.dataset.userLimits) {
        const u = cachedUsers.find((x) => String(x.id) === String(btn.dataset.userLimits));
        if (!u) return;
        editLimitsTarget = { type: 'user', id: u.id, label: u.username };
        document.getElementById('sec-limits-title').textContent = `Edit Limits — ${u.username}`;
        document.getElementById('edit-limit-rate').value = u.rate_limit_per_min || '';
        document.getElementById('edit-limit-start').value = u.access_start_at ? u.access_start_at.slice(0, 16) : '';
        document.getElementById('edit-limit-end').value = u.access_end_at ? u.access_end_at.slice(0, 16) : '';
        document.getElementById('edit-limit-reason').value = '';
        document.getElementById('sec-limits-backdrop').classList.add('open');
      } else if (btn.dataset.keyLimits) {
        const k = cachedKeys.find((x) => x.key_id === btn.dataset.keyLimits);
        if (!k) return;
        editLimitsTarget = { type: 'key', id: k.key_id, label: k.name };
        document.getElementById('sec-limits-title').textContent = `Edit Key Limits — ${k.name}`;
        document.getElementById('edit-limit-rate').value = k.rate_limit_per_min || '';
        document.getElementById('edit-limit-start').value = k.access_start_at ? k.access_start_at.slice(0, 16) : '';
        document.getElementById('edit-limit-end').value = k.access_end_at ? k.access_end_at.slice(0, 16) : '';
        document.getElementById('edit-limit-reason').value = '';
        document.getElementById('sec-limits-backdrop').classList.add('open');
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('sec-limits-cancel').addEventListener('click', () => {
    editLimitsTarget = null;
    document.getElementById('sec-limits-backdrop').classList.remove('open');
  });

  document.getElementById('sec-limits-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!editLimitsTarget) return;
    const payload = {
      rateLimitPerMin: document.getElementById('edit-limit-rate').value || null,
      accessStartAt: document.getElementById('edit-limit-start').value || null,
      accessEndAt: document.getElementById('edit-limit-end').value || null,
      reason: document.getElementById('edit-limit-reason').value.trim()
    };
    const url =
      editLimitsTarget.type === 'user'
        ? `/api/admin/security/users/${editLimitsTarget.id}/limits`
        : `/api/admin/security/api-keys/${encodeURIComponent(editLimitsTarget.id)}/limits`;
    try {
      await api(url, { method: 'PATCH', body: JSON.stringify(payload) });
      editLimitsTarget = null;
      document.getElementById('sec-limits-backdrop').classList.remove('open');
      toast('Limits updated', 'success');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Initial load & 10-second Connected Now polling (paused when tab hidden)
  refreshAll().catch((err) => toast(err.message, 'error'));
  setInterval(() => {
    if (document.hidden) return;
    api('/api/admin/security/connected-now')
      .then((d) => renderConnectedNow(d.connectedNow || []))
      .catch(() => {});
  }, 10000);
})();
