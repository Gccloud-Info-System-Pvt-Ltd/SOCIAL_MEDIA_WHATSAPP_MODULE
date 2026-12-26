/**
 * Admin Security Control API (`/api/admin/security/*`).
 * Strictly protected behind IP Allowlist + Login + Admin MFA + CSRF Token.
 */

const express = require('express');
const { requireAdmin, requireCsrf } = require('../security/securityMiddleware');

function createSecurityAdminRouter(securityService) {
  const router = express.Router();

  // Enforce admin role + MFA on every route, plus CSRF on all mutations
  router.use(requireAdmin);
  router.use(requireCsrf);

  // -------------------- Bootstrap Bundle (Single-Request Console Refresh) --------------------

  router.get('/bootstrap', (req, res) => {
    try {
      const overview = securityService.getAdminOverview();
      const connectedNow = securityService.getConnectedNow();
      const ipRules = securityService.db
        .prepare("SELECT * FROM ip_rules ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'hold' THEN 1 WHEN 'blocked' THEN 2 ELSE 3 END, id DESC")
        .all();
      const publicEndpoints = securityService.db.prepare('SELECT * FROM public_endpoints ORDER BY path_pattern ASC').all();
      const users = securityService.db.prepare(`
        SELECT u.id, u.username, u.role, u.status, u.source, u.mfa_required,
               u.rate_limit_per_min, u.access_start_at, u.access_end_at,
               u.last_login_at, u.created_at, u.updated_at,
               COALESCE(m.enabled, 0) AS mfa_enabled,
               (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > ?) AS active_sessions
        FROM users u
        LEFT JOIN mfa_totp m ON m.user_id = u.id
        ORDER BY u.id ASC
      `).all(Date.now());
      const apiKeys = securityService.db.prepare(`
        SELECT ak.id, ak.key_id, ak.name, ak.user_id, u.username, ak.status,
               ak.rate_limit_per_min, ak.access_start_at, ak.access_end_at,
               ak.last_used_at, ak.created_at
        FROM api_keys ak
        JOIN users u ON u.id = ak.user_id
        ORDER BY ak.id DESC
      `).all();
      const endpoints = securityService.getEndpointsOverview();
      const rateLimitRules = securityService.db.prepare('SELECT * FROM rate_limit_rules ORDER BY scope_type ASC, id ASC').all();
      const logs = securityService.searchLogs({
        user: req.query.user || '',
        ip: req.query.ip || '',
        endpoint: req.query.endpoint || '',
        status: req.query.status || '',
        date: req.query.date || '',
        limit: 150
      });
      const history = securityService.db.prepare('SELECT * FROM admin_history ORDER BY id DESC LIMIT 150').all();

      return res.json({
        success: true,
        csrfToken: req.securitySession?.csrfToken || null,
        overview,
        connectedNow,
        currentIp: req.clientIp,
        currentUser: req.authUser,
        ipRules,
        publicEndpoints,
        users,
        apiKeys,
        endpoints,
        rateLimitRules,
        logs,
        history
      });
    } catch {
      return res.status(500).json({ success: false, error: 'Failed to load security console' });
    }
  });

  // -------------------- Overview & Connected Now --------------------

  router.get('/overview', (req, res) => {
    try {
      const overview = securityService.getAdminOverview();
      const connectedNow = securityService.getConnectedNow();
      return res.json({
        success: true,
        overview,
        connectedNow,
        currentIp: req.clientIp,
        currentUser: req.authUser
      });
    } catch (err) {
      return res.status(500).json({ success: false, error: 'Failed to load security overview' });
    }
  });

  router.get('/connected-now', (req, res) => {
    try {
      return res.json({
        success: true,
        connectedNow: securityService.getConnectedNow(),
        currentIp: req.clientIp
      });
    } catch {
      return res.status(500).json({ success: false, error: 'Failed to load active clients' });
    }
  });

  // -------------------- IP Control & Public Endpoints --------------------

  router.get('/ips', (req, res) => {
    const rules = securityService.db
      .prepare('SELECT * FROM ip_rules ORDER BY CASE status WHEN \'pending\' THEN 0 WHEN \'hold\' THEN 1 WHEN \'blocked\' THEN 2 ELSE 3 END, id DESC')
      .all();
    return res.json({ success: true, rules, currentIp: req.clientIp });
  });

  router.post('/ips', (req, res) => {
    try {
      const { cidrOrIp, status = 'allowed', label = '', rateLimitPerMin = null, reason = '' } = req.body || {};
      const rule = securityService.upsertIpRule({
        cidrOrIp,
        status,
        label: label || null,
        rateLimitPerMin,
        adminUser: req.authUser,
        reason,
        currentAdminIp: req.clientIp,
        adminRequestIp: req.clientIp
      });
      return res.status(201).json({ success: true, rule });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/ips/allow-current', (req, res) => {
    try {
      const rule = securityService.upsertIpRule({
        cidrOrIp: req.clientIp,
        status: 'allowed',
        label: 'Admin browser IP',
        adminUser: req.authUser,
        reason: 'Allow current admin IP',
        currentAdminIp: req.clientIp,
        adminRequestIp: req.clientIp
      });
      return res.json({ success: true, rule });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/ips/:id', (req, res) => {
    try {
      const row = securityService.db.prepare('SELECT * FROM ip_rules WHERE id = ?').get(req.params.id);
      if (!row) return res.status(404).json({ success: false, error: 'IP rule not found' });

      const { status, label, rateLimitPerMin, reason = '' } = req.body || {};
      const rule = securityService.upsertIpRule({
        cidrOrIp: row.cidr_or_ip,
        status: status || row.status,
        label: label !== undefined ? label : row.label,
        rateLimitPerMin: rateLimitPerMin !== undefined ? rateLimitPerMin : row.rate_limit_per_min,
        adminUser: req.authUser,
        reason,
        currentAdminIp: req.clientIp,
        adminRequestIp: req.clientIp
      });
      return res.json({ success: true, rule });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.delete('/ips/:id', (req, res) => {
    try {
      const row = securityService.db.prepare('SELECT * FROM ip_rules WHERE id = ?').get(req.params.id);
      if (!row) return res.status(404).json({ success: false, error: 'IP rule not found' });

      if (row.status === 'allowed' && securityService.ipMatchesRule(req.clientIp, row.cidr_or_ip)) {
        const otherAllowed = securityService.db
          .prepare("SELECT * FROM ip_rules WHERE status = 'allowed' AND id != ?")
          .all(row.id)
          .some((r) => securityService.ipMatchesRule(req.clientIp, r.cidr_or_ip));
        if (!otherAllowed) {
          return res.status(400).json({
            success: false,
            error: 'Lockout protection: cannot remove the only Allowed rule matching your current IP.'
          });
        }
      }

      securityService.db.prepare('DELETE FROM ip_rules WHERE id = ?').run(row.id);
      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'ip.delete',
        targetType: 'ip_rule',
        targetId: row.cidr_or_ip,
        reason: req.body?.reason || 'Deleted IP rule',
        ip: req.clientIp
      });
      return res.json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.get('/public-endpoints', (req, res) => {
    const items = securityService.db.prepare('SELECT * FROM public_endpoints ORDER BY path_pattern ASC').all();
    return res.json({ success: true, publicEndpoints: items });
  });

  router.post('/public-endpoints', (req, res) => {
    try {
      const { method = '*', pathPattern, description = '', enabled = true } = req.body || {};
      const cleanMethod = String(method || '*').toUpperCase();
      const cleanPath = String(pathPattern || '').trim();
      if (!cleanPath.startsWith('/')) {
        return res.status(400).json({ success: false, error: 'Path pattern must start with /' });
      }
      if (cleanPath === '/admin/security' || cleanPath.startsWith('/admin/security') || cleanPath.startsWith('/api/admin/security')) {
        return res.status(400).json({ success: false, error: 'Security console cannot be marked public.' });
      }

      securityService.db.prepare(`
        INSERT INTO public_endpoints (method, path_pattern, description, enabled)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(method, path_pattern) DO UPDATE SET
          description = excluded.description,
          enabled = excluded.enabled
      `).run(cleanMethod, cleanPath, String(description || ''), enabled ? 1 : 0);

      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'public_endpoint.upsert',
        targetType: 'public_endpoint',
        targetId: `${cleanMethod} ${cleanPath}`,
        details: { enabled: Boolean(enabled) },
        ip: req.clientIp
      });
      return res.status(201).json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/public-endpoints/:id', (req, res) => {
    const row = securityService.db.prepare('SELECT * FROM public_endpoints WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ success: false, error: 'Not found' });
    const nextEnabled = req.body?.enabled ? 1 : 0;
    if (!nextEnabled && (row.path_pattern === '/login' || row.path_pattern === '/api/auth/login')) {
      return res.status(400).json({ success: false, error: 'Lockout protection: cannot disable core login endpoint.' });
    }
    securityService.db.prepare('UPDATE public_endpoints SET enabled = ? WHERE id = ?').run(nextEnabled, row.id);
    securityService.recordAdminHistory({
      adminUser: req.authUser,
      action: 'public_endpoint.toggle',
      targetType: 'public_endpoint',
      targetId: `${row.method} ${row.path_pattern}`,
      details: { enabled: Boolean(nextEnabled) },
      ip: req.clientIp
    });
    return res.json({ success: true });
  });

  router.delete('/public-endpoints/:id', (req, res) => {
    const row = securityService.db.prepare('SELECT * FROM public_endpoints WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ success: false, error: 'Not found' });
    if (row.path_pattern === '/login' || row.path_pattern === '/api/auth/login') {
      return res.status(400).json({ success: false, error: 'Lockout protection: cannot remove core login endpoint.' });
    }
    securityService.db.prepare('DELETE FROM public_endpoints WHERE id = ?').run(row.id);
    securityService.recordAdminHistory({
      adminUser: req.authUser,
      action: 'public_endpoint.delete',
      targetType: 'public_endpoint',
      targetId: `${row.method} ${row.path_pattern}`,
      ip: req.clientIp
    });
    return res.json({ success: true });
  });

  // -------------------- Users, Sessions, MFA & API Keys --------------------

  router.get('/users', (req, res) => {
    const users = securityService.db.prepare(`
      SELECT u.id, u.username, u.role, u.status, u.source, u.mfa_required,
             u.rate_limit_per_min, u.access_start_at, u.access_end_at,
             u.last_login_at, u.created_at, u.updated_at,
             COALESCE(m.enabled, 0) AS mfa_enabled,
             (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > ?) AS active_sessions
      FROM users u
      LEFT JOIN mfa_totp m ON m.user_id = u.id
      ORDER BY u.id ASC
    `).all(Date.now());

    const apiKeys = securityService.db.prepare(`
      SELECT ak.id, ak.key_id, ak.name, ak.user_id, u.username, ak.status,
             ak.rate_limit_per_min, ak.access_start_at, ak.access_end_at,
             ak.last_used_at, ak.created_at
      FROM api_keys ak
      JOIN users u ON u.id = ak.user_id
      ORDER BY ak.id DESC
    `).all();

    return res.json({ success: true, users, apiKeys });
  });

  router.post('/users', async (req, res) => {
    try {
      const { username, password, role = 'user', mfaRequired = false, rateLimitPerMin = null, accessStartAt = null, accessEndAt = null, reason = '' } = req.body || {};
      if (!password || typeof password !== 'string' || password.length < 8) {
        return res.status(400).json({ success: false, error: 'Password must be at least 8 characters.' });
      }
      const user = await securityService.createUser({
        username,
        password,
        role,
        mfaRequired: Boolean(mfaRequired),
        rateLimitPerMin,
        accessStartAt,
        accessEndAt,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.status(201).json({ success: true, user });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/users/:id/status', (req, res) => {
    try {
      const { status, reason = '' } = req.body || {};
      const user = securityService.setUserStatus({
        targetUserId: parseInt(req.params.id, 10),
        status,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.json({ success: true, user });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/users/:id/limits', (req, res) => {
    try {
      const { rateLimitPerMin = null, accessStartAt = null, accessEndAt = null, role = null, reason = '' } = req.body || {};
      const user = securityService.setUserLimits({
        targetUserId: parseInt(req.params.id, 10),
        rateLimitPerMin,
        accessStartAt,
        accessEndAt,
        role,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.json({ success: true, user });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/users/:id/end-sessions', (req, res) => {
    try {
      const targetId = parseInt(req.params.id, 10);
      const keepOwn = Number(targetId) === Number(req.authUser.id) ? req.securitySession?.sessionId : null;
      securityService.revokeUserSessions(
        targetId,
        keepOwn,
        req.authUser,
        req.body?.reason || 'Admin ended sessions',
        req.clientIp
      );
      return res.json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/users/:id/reset-mfa', (req, res) => {
    try {
      const targetId = parseInt(req.params.id, 10);
      const user = securityService.db.prepare('SELECT id, username FROM users WHERE id = ?').get(targetId);
      if (!user) return res.status(404).json({ success: false, error: 'User not found' });

      securityService.db.prepare('DELETE FROM mfa_totp WHERE user_id = ?').run(user.id);
      securityService.db.prepare('DELETE FROM mfa_backup_codes WHERE user_id = ?').run(user.id);
      const keepOwn = Number(user.id) === Number(req.authUser.id) ? req.securitySession?.sessionId : null;
      securityService.revokeUserSessions(user.id, keepOwn);

      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'user.reset_mfa',
        targetType: 'user',
        targetId: user.username,
        reason: req.body?.reason || 'Admin MFA reset',
        ip: req.clientIp
      });
      return res.json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/api-keys', async (req, res) => {
    try {
      const { name, userId, rateLimitPerMin = null, accessStartAt = null, accessEndAt = null, reason = '' } = req.body || {};
      const created = await securityService.createApiKey({
        name,
        userId: parseInt(userId, 10),
        rateLimitPerMin,
        accessStartAt,
        accessEndAt,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.status(201).json({ success: true, ...created });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/api-keys/:keyId/status', (req, res) => {
    try {
      const { status, reason = '' } = req.body || {};
      const key = securityService.setApiKeyStatus({
        keyId: req.params.keyId,
        status,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.json({ success: true, key });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.patch('/api-keys/:keyId/limits', (req, res) => {
    try {
      const { rateLimitPerMin = null, accessStartAt = null, accessEndAt = null, reason = '' } = req.body || {};
      const row = securityService.db.prepare('SELECT * FROM api_keys WHERE key_id = ?').get(req.params.keyId);
      if (!row) return res.status(404).json({ success: false, error: 'API key not found' });

      securityService.db.prepare(`
        UPDATE api_keys SET rate_limit_per_min = ?, access_start_at = ?, access_end_at = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(
        rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null,
        accessStartAt || null,
        accessEndAt || null,
        row.id
      );
      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'api_key.update_limits',
        targetType: 'api_key',
        targetId: row.key_id,
        reason,
        details: { rateLimitPerMin, accessStartAt, accessEndAt },
        ip: req.clientIp
      });
      return res.json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  // -------------------- Endpoints Control --------------------

  router.get('/endpoints', (req, res) => {
    return res.json({
      success: true,
      ...securityService.getEndpointsOverview()
    });
  });

  router.post('/endpoints/rules', (req, res) => {
    try {
      const { method = '*', endpointPattern, subjectType = 'all', subjectId = 0, status = 'active', rateLimitPerMin = null, reason = '' } = req.body || {};
      const rule = securityService.upsertEndpointRule({
        method,
        endpointPattern,
        subjectType,
        subjectId,
        status,
        rateLimitPerMin,
        adminUser: req.authUser,
        reason,
        ip: req.clientIp
      });
      return res.status(201).json({ success: true, rule });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.delete('/endpoints/rules/:id', (req, res) => {
    const row = securityService.db.prepare('SELECT * FROM endpoint_rules WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ success: false, error: 'Rule not found' });
    securityService.db.prepare('DELETE FROM endpoint_rules WHERE id = ?').run(row.id);
    securityService.recordAdminHistory({
      adminUser: req.authUser,
      action: 'endpoint_rule.delete',
      targetType: 'endpoint_rule',
      targetId: `${row.method} ${row.endpoint_pattern}`,
      ip: req.clientIp
    });
    return res.json({ success: true });
  });

  // -------------------- Rate Limits & Settings --------------------

  router.get('/rate-limits', (req, res) => {
    const rules = securityService.db.prepare('SELECT * FROM rate_limit_rules ORDER BY scope_type ASC, id ASC').all();
    return res.json({
      success: true,
      rules,
      settings: {
        logRetentionDays: securityService.getLogRetentionDays(),
        ipControlEnabled: securityService.isIpControlEnabled()
      }
    });
  });

  router.post('/rate-limits', (req, res) => {
    try {
      const { scopeType, scopeValue, maxRequests, windowSeconds = 60, reason = '' } = req.body || {};
      if (!['global', 'user', 'ip', 'endpoint'].includes(scopeType)) {
        return res.status(400).json({ success: false, error: 'Invalid scope type' });
      }
      const cleanVal = scopeType === 'global' ? '*' : String(scopeValue || '').trim();
      if (!cleanVal) return res.status(400).json({ success: false, error: 'Scope value required' });
      const maxReq = parseInt(maxRequests, 10);
      if (!Number.isFinite(maxReq) || maxReq < 1 || maxReq > 100000) {
        return res.status(400).json({ success: false, error: 'maxRequests must be between 1 and 100000' });
      }

      securityService.db.prepare(`
        INSERT INTO rate_limit_rules (scope_type, scope_value, max_requests, window_seconds, updated_at)
        VALUES (?, ?, ?, ?, datetime('now'))
        ON CONFLICT(scope_type, scope_value) DO UPDATE SET
          max_requests = excluded.max_requests,
          window_seconds = excluded.window_seconds,
          updated_at = datetime('now')
      `).run(scopeType, cleanVal, maxReq, parseInt(windowSeconds, 10) || 60);

      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'rate_limit.upsert',
        targetType: 'rate_limit_rule',
        targetId: `${scopeType}:${cleanVal}`,
        reason,
        details: { maxRequests: maxReq },
        ip: req.clientIp
      });
      return res.status(201).json({ success: true });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  router.delete('/rate-limits/:id', (req, res) => {
    const row = securityService.db.prepare('SELECT * FROM rate_limit_rules WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ success: false, error: 'Rate limit rule not found' });
    if (row.scope_type === 'global' && row.scope_value === '*') {
      return res.status(400).json({ success: false, error: 'Cannot delete global default rule; edit its limit instead.' });
    }
    securityService.db.prepare('DELETE FROM rate_limit_rules WHERE id = ?').run(row.id);
    securityService.recordAdminHistory({
      adminUser: req.authUser,
      action: 'rate_limit.delete',
      targetType: 'rate_limit_rule',
      targetId: `${row.scope_type}:${row.scope_value}`,
      ip: req.clientIp
    });
    return res.json({ success: true });
  });

  router.patch('/settings', (req, res) => {
    try {
      const { logRetentionDays, ipControlEnabled } = req.body || {};
      if (logRetentionDays !== undefined) {
        const days = parseInt(logRetentionDays, 10);
        if (!Number.isFinite(days) || days < 1 || days > 3650) {
          return res.status(400).json({ success: false, error: 'Retention days must be between 1 and 3650.' });
        }
        securityService.setSetting('log_retention_days', days);
        securityService.pruneOldLogs(days);
      }
      if (ipControlEnabled !== undefined) {
        if (Boolean(ipControlEnabled)) {
          // Ensure current admin IP is allowed before enabling IP control
          securityService.upsertIpRule({
            cidrOrIp: req.clientIp,
            status: 'allowed',
            label: 'Auto-allowed before IP control activation',
            adminUser: req.authUser,
            reason: 'Auto lockout protection',
            currentAdminIp: req.clientIp,
            adminRequestIp: req.clientIp
          });
        }
        securityService.setSetting('ip_control_enabled', Boolean(ipControlEnabled) ? '1' : '0');
      }

      securityService.recordAdminHistory({
        adminUser: req.authUser,
        action: 'settings.update',
        targetType: 'security_settings',
        targetId: 'global',
        details: { logRetentionDays, ipControlEnabled },
        ip: req.clientIp
      });
      return res.json({
        success: true,
        settings: {
          logRetentionDays: securityService.getLogRetentionDays(),
          ipControlEnabled: securityService.isIpControlEnabled()
        }
      });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  });

  // -------------------- Logs & Admin History --------------------

  router.get('/logs', (req, res) => {
    const logs = securityService.searchLogs({
      user: req.query.user || '',
      ip: req.query.ip || '',
      endpoint: req.query.endpoint || '',
      status: req.query.status || '',
      date: req.query.date || '',
      limit: req.query.limit || 150
    });
    return res.json({ success: true, logs });
  });

  router.get('/history', (req, res) => {
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit, 10) || 150));
    const history = securityService.db
      .prepare('SELECT * FROM admin_history ORDER BY id DESC LIMIT ?')
      .all(limit);
    return res.json({ success: true, history });
  });

  return router;
}

module.exports = createSecurityAdminRouter;
