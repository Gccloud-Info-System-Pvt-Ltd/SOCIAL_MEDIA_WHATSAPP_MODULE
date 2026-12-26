/**
 * Core Security Service backed exclusively by SQLite WAL (zero MySQL writes).
 * Handles Argon2id auth, TOTP MFA + encrypted secrets + hashed backup codes,
 * IP & CIDR rules, per-user/key/endpoint access rules, rate limits, request logging, and audit history.
 */

const crypto = require('crypto');
const ipaddr = require('ipaddr.js');
const UAParser = require('ua-parser-js');
const { openSecurityDatabase, restrictPermissions } = require('./securityDb');
const {
  hashPassword,
  verifyPassword,
  hashSecretToken,
  verifySecretToken,
  encryptText,
  decryptText,
  generateTotpSecret,
  buildTotpUri,
  generateTotpQrDataUrl,
  verifyTotpToken,
  generateBackupCodes,
  generateApiKeyMaterial,
  sha256Hex,
  signSessionValue,
  safeEqualStrings
} = require('./cryptoUtils');

const AUTH_FAIL_MAX = 5;
const AUTH_FAIL_WINDOW_MS = 15 * 60 * 1000;
const SESSION_COOKIE_NAME = 'wa_monitor_session';
const DEFAULT_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const REMEMBER_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

class SecurityService {
  constructor(options = {}) {
    const opened = openSecurityDatabase(options.dbPath);
    this.db = opened.db;
    this.dbPath = opened.dbPath;
    this.cookieName = SESSION_COOKIE_NAME;
    this.knownEndpoints = new Set();

    // Prune expired sessions/logs at startup and periodically every 6 hours
    this.pruneOldLogs();
    this.pruneExpiredSessions();
    this._pruneTimer = setInterval(() => {
      this.pruneOldLogs();
      this.pruneExpiredSessions();
    }, 6 * 60 * 60 * 1000);
    if (this._pruneTimer.unref) this._pruneTimer.unref();
  }

  close() {
    if (this._pruneTimer) {
      clearInterval(this._pruneTimer);
      this._pruneTimer = null;
    }
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  registerKnownEndpoints(list = []) {
    for (const item of list) {
      if (item) this.knownEndpoints.add(item);
    }
  }

  getSetting(key, fallback = null) {
    const row = this.db.prepare('SELECT value FROM security_settings WHERE key = ?').get(key);
    return row ? row.value : fallback;
  }

  setSetting(key, value) {
    this.db.prepare(`
      INSERT INTO security_settings (key, value, updated_at)
      VALUES (?, ?, datetime('now'))
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
    `).run(key, String(value));
  }

  getLogRetentionDays() {
    const val = parseInt(this.getSetting('log_retention_days', '30'), 10);
    return Number.isFinite(val) && val > 0 ? val : 30;
  }

  isIpControlEnabled() {
    return this.getSetting('ip_control_enabled', '1') !== '0';
  }

  // -------------------- IP Parsing & Proxy Trust --------------------

  normalizeIp(rawIp) {
    if (!rawIp || typeof rawIp !== 'string') return '0.0.0.0';
    let cleaned = rawIp.trim();
    // Strip brackets or port for IPv4/IPv6
    if (cleaned.startsWith('[') && cleaned.includes(']')) {
      cleaned = cleaned.slice(1, cleaned.indexOf(']'));
    } else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(cleaned)) {
      cleaned = cleaned.split(':')[0];
    }
    try {
      let parsed = ipaddr.parse(cleaned);
      if (parsed.kind() === 'ipv6' && parsed.isIPv4MappedAddress()) {
        parsed = parsed.toIPv4Address();
      }
      return parsed.toNormalizedString();
    } catch {
      return cleaned;
    }
  }

  getTrustedProxies() {
    const configured = process.env.TRUSTED_PROXIES || '127.0.0.1,::1';
    return configured
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  ipMatchesRule(ipStr, ruleStr) {
    try {
      const normalizedIp = this.normalizeIp(ipStr);
      const addr = ipaddr.parse(normalizedIp);
      if (ruleStr.includes('/')) {
        const [netStr, prefixStr] = ruleStr.split('/');
        const prefix = parseInt(prefixStr, 10);
        const net = ipaddr.parse(this.normalizeIp(netStr));
        if (addr.kind() !== net.kind()) return false;
        return addr.match(net, prefix);
      }
      return normalizedIp === this.normalizeIp(ruleStr);
    } catch {
      return false;
    }
  }

  isTrustedProxy(ip) {
    const proxies = this.getTrustedProxies();
    return proxies.some((proxyRule) => this.ipMatchesRule(ip, proxyRule));
  }

  extractClientIp(req) {
    const socketIp = this.normalizeIp(req.socket?.remoteAddress || req.connection?.remoteAddress || '');
    if (!socketIp) return '0.0.0.0';

    if (this.isTrustedProxy(socketIp) && req.headers?.['x-forwarded-for']) {
      const xffParts = String(req.headers['x-forwarded-for'])
        .split(',')
        .map((p) => this.normalizeIp(p))
        .filter((p) => ipaddr.isValid(p));

      // Walk right-to-left past trusted proxies to find the originating client IP
      for (let i = xffParts.length - 1; i >= 0; i--) {
        if (!this.isTrustedProxy(xffParts[i])) {
          return xffParts[i];
        }
      }
      if (xffParts.length > 0) {
        return xffParts[0];
      }
    }
    return socketIp;
  }

  parseUserAgent(req) {
    const ua = req.headers?.['user-agent'] || '';
    const parsed = new UAParser(ua).getResult();
    const browser = parsed.browser?.name
      ? `${parsed.browser.name}${parsed.browser.version ? ' ' + parsed.browser.version.split('.')[0] : ''}`
      : 'Unknown';
    const os = parsed.os?.name
      ? `${parsed.os.name}${parsed.os.version ? ' ' + parsed.os.version : ''}`
      : 'Unknown';
    const device = parsed.device?.type || (ua.toLowerCase().includes('curl') || ua.toLowerCase().includes('axios') ? 'CLI/API' : 'Desktop');
    return { ua: ua.slice(0, 255), browser, os, device };
  }

  // -------------------- Public Endpoints & IP Control --------------------

  pathMatchesPattern(pattern, targetPath) {
    if (!pattern) return false;
    if (pattern === '*' || pattern === targetPath) return true;
    if (pattern.endsWith('/*')) {
      const prefix = pattern.slice(0, -1);
      return targetPath.startsWith(prefix);
    }
    if (pattern.endsWith('*')) {
      return targetPath.startsWith(pattern.slice(0, -1));
    }
    return false;
  }

  isPublicEndpoint(method, pathname) {
    const upperMethod = String(method || 'GET').toUpperCase();
    const rows = this.db.prepare('SELECT method, path_pattern FROM public_endpoints WHERE enabled = 1').all();
    return rows.some((row) => {
      const methodOk = row.method === '*' || row.method.toUpperCase() === upperMethod;
      return methodOk && this.pathMatchesPattern(row.path_pattern, pathname);
    });
  }

  checkIpAccess(ip) {
    const normalized = this.normalizeIp(ip);
    const rules = this.db.prepare('SELECT * FROM ip_rules ORDER BY id ASC').all();
    const matching = rules.filter((r) => this.ipMatchesRule(normalized, r.cidr_or_ip));

    if (matching.length === 0) {
      // Auto-register unseen IP as pending and deny protected access
      this.db.prepare(`
        INSERT OR IGNORE INTO ip_rules (cidr_or_ip, status, label, created_by)
        VALUES (?, 'pending', 'Auto-detected unseen IP', 'system')
      `).run(normalized);
      return {
        ip: normalized,
        allowed: false,
        status: 'pending',
        code: 'IP_PENDING',
        matchedRule: null
      };
    }

    // Update last_seen_at for matching single-IP or range rules
    const updateSeen = this.db.prepare("UPDATE ip_rules SET last_seen_at = datetime('now') WHERE id = ?");
    for (const r of matching) {
      updateSeen.run(r.id);
    }

    // Strict precedence: blocked > hold > pending > allowed
    const priorityOrder = ['blocked', 'hold', 'pending', 'allowed'];
    let winningRule = matching[0];
    for (const status of priorityOrder) {
      const found = matching.find((r) => r.status === status);
      if (found) {
        winningRule = found;
        break;
      }
    }

    return {
      ip: normalized,
      allowed: winningRule.status === 'allowed',
      status: winningRule.status,
      code: winningRule.status === 'allowed' ? 'OK' : `IP_${winningRule.status.toUpperCase()}`,
      matchedRule: winningRule
    };
  }

  validateIpOrCidr(input) {
    const trimmed = String(input || '').trim();
    if (!trimmed) throw new Error('IP or CIDR is required');
    if (trimmed.includes('/')) {
      if (!ipaddr.isValidCIDR(trimmed)) throw new Error('Invalid CIDR range');
      const [netStr, prefixStr] = trimmed.split('/');
      return `${this.normalizeIp(netStr)}/${parseInt(prefixStr, 10)}`;
    }
    if (!ipaddr.isValid(trimmed)) throw new Error('Invalid IP address');
    return this.normalizeIp(trimmed);
  }

  upsertIpRule({ cidrOrIp, status, label = null, rateLimitPerMin = null, adminUser, reason = '', currentAdminIp = null, adminRequestIp = null }) {
    const validTarget = this.validateIpOrCidr(cidrOrIp);
    if (!['pending', 'allowed', 'hold', 'blocked'].includes(status)) {
      throw new Error('Invalid IP status');
    }

    if ((status === 'blocked' || status === 'hold') && currentAdminIp && this.ipMatchesRule(currentAdminIp, validTarget)) {
      throw new Error('Lockout protection: cannot hold or block your own current IP address');
    }

    this.db.prepare(`
      INSERT INTO ip_rules (cidr_or_ip, status, label, rate_limit_per_min, created_by, updated_at)
      VALUES (?, ?, ?, ?, ?, datetime('now'))
      ON CONFLICT(cidr_or_ip) DO UPDATE SET
        status = excluded.status,
        label = COALESCE(excluded.label, ip_rules.label),
        rate_limit_per_min = excluded.rate_limit_per_min,
        updated_at = datetime('now')
    `).run(validTarget, status, label, rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null, adminUser?.username || 'system');

    this.recordAdminHistory({
      adminUser,
      action: `ip.${status}`,
      targetType: 'ip_rule',
      targetId: validTarget,
      reason,
      details: { status, label, rateLimitPerMin },
      ip: adminRequestIp || currentAdminIp
    });

    return this.db.prepare('SELECT * FROM ip_rules WHERE cidr_or_ip = ?').get(validTarget);
  }

  // -------------------- Users, Setup & Auth (Argon2id + TOTP + Read-Only MySQL fallback) --------------------

  getAdminCount() {
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND status = 'active'").get();
    return row?.cnt || 0;
  }

  hasAnyAdmin() {
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").get();
    return (row?.cnt || 0) > 0;
  }

  async createUser({ username, password, role = 'user', mfaRequired = null, source = 'local', accessStartAt = null, accessEndAt = null, rateLimitPerMin = null, adminUser = null, reason = '', ip = null }) {
    const cleanUser = String(username || '').trim();
    if (!/^[a-zA-Z0-9_.-]{3,64}$/.test(cleanUser)) {
      throw new Error('Username must be 3-64 characters (letters, numbers, _, ., -)');
    }
    if (!['admin', 'user'].includes(role)) {
      throw new Error('Role must be admin or user');
    }
    const existing = this.db.prepare('SELECT id FROM users WHERE username = ?').get(cleanUser);
    if (existing) {
      throw new Error('Username already exists');
    }

    const passwordHash = await hashPassword(password);
    const enforceMfa = role === 'admin' ? 1 : (mfaRequired ? 1 : 0);

    const info = this.db.prepare(`
      INSERT INTO users (username, role, status, password_hash, source, mfa_required, rate_limit_per_min, access_start_at, access_end_at)
      VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?)
    `).run(
      cleanUser,
      role,
      passwordHash,
      source,
      enforceMfa,
      rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null,
      accessStartAt || null,
      accessEndAt || null
    );

    if (adminUser) {
      this.recordAdminHistory({
        adminUser,
        action: 'user.create',
        targetType: 'user',
        targetId: cleanUser,
        reason,
        details: { role, mfaRequired: Boolean(enforceMfa) },
        ip
      });
    }

    return this.getUserPublicById(info.lastInsertRowid);
  }

  getUserPublicById(id) {
    return this.db.prepare(`
      SELECT u.id, u.username, u.role, u.status, u.source, u.mfa_required,
             u.rate_limit_per_min, u.access_start_at, u.access_end_at,
             u.last_login_at, u.created_at, u.updated_at,
             COALESCE(m.enabled, 0) AS mfa_enabled
      FROM users u
      LEFT JOIN mfa_totp m ON m.user_id = u.id
      WHERE u.id = ?
    `).get(id);
  }

  checkAuthAttemptLimit(scope, key) {
    const bucket = `${scope}:${key}`;
    const now = Date.now();
    const row = this.db.prepare('SELECT * FROM auth_attempts WHERE bucket_key = ?').get(bucket);
    if (!row) return { allowed: true, remaining: AUTH_FAIL_MAX };

    if (row.locked_until && row.locked_until > now) {
      return {
        allowed: false,
        retryAfterSec: Math.ceil((row.locked_until - now) / 1000),
        failures: row.failures
      };
    }

    if (now - row.first_failure_at > AUTH_FAIL_WINDOW_MS) {
      this.db.prepare('DELETE FROM auth_attempts WHERE bucket_key = ?').run(bucket);
      return { allowed: true, remaining: AUTH_FAIL_MAX };
    }

    return { allowed: true, remaining: Math.max(0, AUTH_FAIL_MAX - row.failures) };
  }

  recordAuthFailure(scope, key) {
    const bucket = `${scope}:${key}`;
    const now = Date.now();
    const tx = this.db.transaction(() => {
      const row = this.db.prepare('SELECT * FROM auth_attempts WHERE bucket_key = ?').get(bucket);
      if (!row || (now - row.first_failure_at > AUTH_FAIL_WINDOW_MS)) {
        this.db.prepare(`
          INSERT INTO auth_attempts (bucket_key, failures, first_failure_at, locked_until)
          VALUES (?, 1, ?, NULL)
          ON CONFLICT(bucket_key) DO UPDATE SET failures = 1, first_failure_at = excluded.first_failure_at, locked_until = NULL
        `).run(bucket, now);
        return 1;
      }
      const nextFailures = row.failures + 1;
      const lockedUntil = nextFailures >= AUTH_FAIL_MAX ? now + AUTH_FAIL_WINDOW_MS : null;
      this.db.prepare(`
        UPDATE auth_attempts SET failures = ?, locked_until = ? WHERE bucket_key = ?
      `).run(nextFailures, lockedUntil, bucket);
      return nextFailures;
    });
    return tx();
  }

  clearAuthFailures(scope, key) {
    this.db.prepare('DELETE FROM auth_attempts WHERE bucket_key = ?').run(`${scope}:${key}`);
  }

  isWithinAccessWindow(startAt, endAt) {
    const now = Date.now();
    if (startAt) {
      const s = Date.parse(startAt);
      if (Number.isFinite(s) && now < s) return { ok: false, reason: 'access_not_started' };
    }
    if (endAt) {
      const e = Date.parse(endAt);
      if (Number.isFinite(e) && now > e) return { ok: false, reason: 'access_expired' };
    }
    return { ok: true };
  }

  async authenticateLogin({ username, password, ip, req, mysqlLookupFn = null }) {
    const cleanUser = String(username || '').trim();
    const attemptKey = `${ip}:${cleanUser.toLowerCase()}`;
    const limitState = this.checkAuthAttemptLimit('login', attemptKey);
    if (!limitState.allowed) {
      return { ok: false, status: 429, code: 'RATE_LIMITED', error: `Too many failed login attempts. Try again in ${limitState.retryAfterSec}s.`, retryAfterSec: limitState.retryAfterSec };
    }

    let user = this.db.prepare('SELECT * FROM users WHERE username = ?').get(cleanUser);
    let verified = false;

    if (user) {
      verified = await verifyPassword(user.password_hash, password);
    } else if (typeof mysqlLookupFn === 'function') {
      // Optional read-only MySQL user lookup; if verified, save Argon2id hash into SQLite
      const mysqlUser = await mysqlLookupFn(cleanUser, password);
      if (mysqlUser) {
        verified = true;
        const created = await this.createUser({
          username: cleanUser,
          password,
          role: mysqlUser.role === 'admin' ? 'admin' : 'user',
          source: 'mysql_migrated'
        });
        user = this.db.prepare('SELECT * FROM users WHERE id = ?').get(created.id);
      }
    }

    if (!user || !verified) {
      this.recordAuthFailure('login', attemptKey);
      return { ok: false, status: 401, code: 'INVALID_CREDENTIALS', error: 'Invalid username or password.' };
    }

    if (user.status !== 'active') {
      return { ok: false, status: 403, code: `USER_${user.status.toUpperCase()}`, error: `Account is currently ${user.status}.` };
    }

    const windowCheck = this.isWithinAccessWindow(user.access_start_at, user.access_end_at);
    if (!windowCheck.ok) {
      return { ok: false, status: 403, code: windowCheck.reason.toUpperCase(), error: 'Account access is outside its scheduled window.' };
    }

    this.clearAuthFailures('login', attemptKey);

    const mfaRow = this.db.prepare('SELECT enabled FROM mfa_totp WHERE user_id = ?').get(user.id);
    const mfaEnabled = Boolean(mfaRow?.enabled);
    const mfaRequired = user.role === 'admin' || Boolean(user.mfa_required) || mfaEnabled;

    return {
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        status: user.status,
        mfaRequired,
        mfaEnabled
      }
    };
  }

  // -------------------- Sessions & CSRF --------------------

  createSession({ user, req, ip, mfaVerified = false, rememberMe = false }) {
    const ttlMs = rememberMe ? REMEMBER_SESSION_TTL_MS : DEFAULT_SESSION_TTL_MS;
    const expiresAt = Date.now() + ttlMs;
    const sessionId = crypto.randomUUID();
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const { ua, browser, os, device } = this.parseUserAgent(req);

    this.db.prepare(`
      INSERT INTO sessions (id, user_id, token_hash, csrf_token, ip, user_agent, browser, os, device, mfa_verified, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(sessionId, user.id, tokenHash, csrfToken, ip, ua, browser, os, device, mfaVerified ? 1 : 0, expiresAt);

    this.db.prepare("UPDATE users SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?").run(user.id);

    const cookiePayload = `${sessionId}.${rawToken}`;
    const sig = signSessionValue(cookiePayload);
    return {
      sessionId,
      cookieValue: `${cookiePayload}.${sig}`,
      csrfToken,
      maxAgeMs: ttlMs,
      expiresAt,
      mfaVerified
    };
  }

  parseCookies(cookieHeader) {
    if (!cookieHeader || typeof cookieHeader !== 'string') return {};
    const out = {};
    for (const part of cookieHeader.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k) out[k] = decodeURIComponent(v);
    }
    return out;
  }

  getSessionFromRequest(req) {
    const cookies = this.parseCookies(req.headers?.cookie);
    const rawCookie = cookies[this.cookieName];
    if (!rawCookie || typeof rawCookie !== 'string') return null;

    const parts = rawCookie.split('.');
    if (parts.length !== 3) return null;

    const [sessionId, rawToken, sig] = parts;
    const expectedSig = signSessionValue(`${sessionId}.${rawToken}`);
    if (!safeEqualStrings(sig, expectedSig)) return null;

    const tokenHash = sha256Hex(rawToken);
    const row = this.db.prepare(`
      SELECT s.*, u.username, u.role, u.status AS user_status, u.mfa_required,
             u.rate_limit_per_min AS user_rate_limit, u.access_start_at, u.access_end_at,
             COALESCE(m.enabled, 0) AS mfa_enabled
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      LEFT JOIN mfa_totp m ON m.user_id = u.id
      WHERE s.id = ? AND s.token_hash = ? AND s.revoked_at IS NULL
    `).get(sessionId, tokenHash);

    if (!row || row.expires_at < Date.now()) {
      return null;
    }

    this.db.prepare("UPDATE sessions SET last_seen_at = datetime('now') WHERE id = ?").run(sessionId);

    return {
      sessionId: row.id,
      userId: row.user_id,
      username: row.username,
      role: row.role,
      userStatus: row.user_status,
      userRateLimit: row.user_rate_limit,
      accessStartAt: row.access_start_at,
      accessEndAt: row.access_end_at,
      csrfToken: row.csrf_token,
      mfaVerified: Boolean(row.mfa_verified),
      mfaEnabled: Boolean(row.mfa_enabled),
      mfaRequired: row.role === 'admin' || Boolean(row.mfa_required) || Boolean(row.mfa_enabled)
    };
  }

  revokeSession(sessionId, adminUser = null, reason = '', ip = null) {
    this.db.prepare("UPDATE sessions SET revoked_at = datetime('now') WHERE id = ?").run(sessionId);
    if (adminUser) {
      this.recordAdminHistory({
        adminUser,
        action: 'session.revoke',
        targetType: 'session',
        targetId: sessionId,
        reason,
        ip
      });
    }
  }

  revokeUserSessions(userId, exceptSessionId = null, adminUser = null, reason = '', ip = null) {
    if (exceptSessionId) {
      this.db.prepare("UPDATE sessions SET revoked_at = datetime('now') WHERE user_id = ? AND id != ? AND revoked_at IS NULL").run(userId, exceptSessionId);
    } else {
      this.db.prepare("UPDATE sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL").run(userId);
    }
    if (adminUser) {
      this.recordAdminHistory({
        adminUser,
        action: 'user.end_sessions',
        targetType: 'user',
        targetId: String(userId),
        reason,
        ip
      });
    }
  }

  // -------------------- TOTP MFA Setup & Verification --------------------

  async beginMfaEnrollment(userId) {
    const user = this.db.prepare('SELECT id, username FROM users WHERE id = ?').get(userId);
    if (!user) throw new Error('User not found');

    const secret = generateTotpSecret();
    const secretEncrypted = encryptText(secret);
    const otpauthUri = buildTotpUri(user.username, secret);
    const qrDataUrl = await generateTotpQrDataUrl(otpauthUri);

    this.db.prepare(`
      INSERT INTO mfa_totp (user_id, secret_encrypted, enabled, verified_at, updated_at)
      VALUES (?, ?, 0, NULL, datetime('now'))
      ON CONFLICT(user_id) DO UPDATE SET
        secret_encrypted = excluded.secret_encrypted,
        enabled = 0,
        verified_at = NULL,
        updated_at = datetime('now')
    `).run(userId, secretEncrypted);

    return { otpauthUri, qrDataUrl, manualKey: secret };
  }

  async completeMfaEnrollment({ userId, sessionId, totpCode }) {
    const mfaRow = this.db.prepare('SELECT * FROM mfa_totp WHERE user_id = ?').get(userId);
    if (!mfaRow) throw new Error('MFA setup has not been started');

    const secret = decryptText(mfaRow.secret_encrypted);
    if (!verifyTotpToken(secret, totpCode)) {
      throw new Error('Invalid 6-digit authenticator code');
    }

    const backupCodes = generateBackupCodes(10);
    const hashedCodes = await Promise.all(backupCodes.map((c) => hashSecretToken(c)));

    const tx = this.db.transaction(() => {
      this.db.prepare("UPDATE mfa_totp SET enabled = 1, verified_at = datetime('now'), updated_at = datetime('now') WHERE user_id = ?").run(userId);
      this.db.prepare('DELETE FROM mfa_backup_codes WHERE user_id = ?').run(userId);
      const insertCode = this.db.prepare('INSERT INTO mfa_backup_codes (user_id, code_hash) VALUES (?, ?)');
      for (const h of hashedCodes) {
        insertCode.run(userId, h);
      }
      if (sessionId) {
        this.db.prepare('UPDATE sessions SET mfa_verified = 1 WHERE id = ?').run(sessionId);
      }
    });
    tx();

    return { backupCodes };
  }

  async verifyMfaChallenge({ userId, sessionId, code, ip }) {
    const attemptKey = `${ip}:${userId}`;
    const limitState = this.checkAuthAttemptLimit('mfa', attemptKey);
    if (!limitState.allowed) {
      return { ok: false, status: 429, code: 'RATE_LIMITED', error: `Too many failed MFA attempts. Try again in ${limitState.retryAfterSec}s.`, retryAfterSec: limitState.retryAfterSec };
    }

    const cleaned = String(code || '').trim().toUpperCase();
    const mfaRow = this.db.prepare('SELECT * FROM mfa_totp WHERE user_id = ? AND enabled = 1').get(userId);
    if (!mfaRow) {
      return { ok: false, status: 400, code: 'MFA_NOT_ENROLLED', error: 'MFA is not enabled on this account; complete enrollment first.' };
    }

    let matched = false;
    let usedBackupCode = false;

    if (/^\d{6}$/.test(cleaned.replace(/\s+/g, ''))) {
      const secret = decryptText(mfaRow.secret_encrypted);
      matched = verifyTotpToken(secret, cleaned);
    }

    if (!matched) {
      const unusedCodes = this.db.prepare('SELECT * FROM mfa_backup_codes WHERE user_id = ? AND used_at IS NULL').all(userId);
      for (const row of unusedCodes) {
        if (await verifySecretToken(row.code_hash, cleaned)) {
          this.db.prepare("UPDATE mfa_backup_codes SET used_at = datetime('now') WHERE id = ?").run(row.id);
          matched = true;
          usedBackupCode = true;
          break;
        }
      }
    }

    if (!matched) {
      this.recordAuthFailure('mfa', attemptKey);
      return { ok: false, status: 401, code: 'INVALID_MFA_CODE', error: 'Invalid MFA or backup code.' };
    }

    this.clearAuthFailures('mfa', attemptKey);
    this.db.prepare('UPDATE sessions SET mfa_verified = 1 WHERE id = ?').run(sessionId);
    return { ok: true, usedBackupCode };
  }

  async resetPasswordWithBackupOrCurrent({ username, currentPassword = null, backupCode = null, newPassword, ip }) {
    const cleanUser = String(username || '').trim();
    const attemptKey = `${ip}:${cleanUser.toLowerCase()}`;
    const limitState = this.checkAuthAttemptLimit('password_reset', attemptKey);
    if (!limitState.allowed) {
      return { ok: false, status: 429, code: 'RATE_LIMITED', error: `Too many password reset attempts. Try again in ${limitState.retryAfterSec}s.` };
    }

    const user = this.db.prepare('SELECT * FROM users WHERE username = ?').get(cleanUser);
    if (!user) {
      this.recordAuthFailure('password_reset', attemptKey);
      return { ok: false, status: 401, code: 'INVALID_RESET_PROOF', error: 'Verification failed.' };
    }

    let verified = false;
    if (currentPassword) {
      verified = await verifyPassword(user.password_hash, currentPassword);
    } else if (backupCode) {
      const cleaned = String(backupCode).trim().toUpperCase();
      const unusedCodes = this.db.prepare('SELECT * FROM mfa_backup_codes WHERE user_id = ? AND used_at IS NULL').all(user.id);
      for (const row of unusedCodes) {
        if (await verifySecretToken(row.code_hash, cleaned)) {
          this.db.prepare("UPDATE mfa_backup_codes SET used_at = datetime('now') WHERE id = ?").run(row.id);
          verified = true;
          break;
        }
      }
    }

    if (!verified) {
      this.recordAuthFailure('password_reset', attemptKey);
      return { ok: false, status: 401, code: 'INVALID_RESET_PROOF', error: 'Invalid credentials or backup code.' };
    }

    const newHash = await hashPassword(newPassword);
    this.db.prepare("UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?").run(newHash, user.id);
    this.revokeUserSessions(user.id);
    this.clearAuthFailures('password_reset', attemptKey);
    return { ok: true };
  }

  // -------------------- API Keys --------------------

  async createApiKey({ name, userId, rateLimitPerMin = null, accessStartAt = null, accessEndAt = null, adminUser, reason = '', ip = null }) {
    const cleanName = String(name || '').trim();
    if (!cleanName) throw new Error('API key name is required');
    const user = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
    if (!user) throw new Error('User not found');

    const { keyId, secret, fullKey } = generateApiKeyMaterial();
    const keyHash = await hashSecretToken(secret);

    this.db.prepare(`
      INSERT INTO api_keys (key_id, name, user_id, key_hash, status, rate_limit_per_min, access_start_at, access_end_at)
      VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
    `).run(keyId, cleanName, userId, keyHash, rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null, accessStartAt || null, accessEndAt || null);

    this.recordAdminHistory({
      adminUser,
      action: 'api_key.create',
      targetType: 'api_key',
      targetId: keyId,
      reason,
      details: { name: cleanName, userId },
      ip
    });

    return { keyId, name: cleanName, apiKey: fullKey };
  }

  async verifyApiKey(rawHeader) {
    if (!rawHeader || typeof rawHeader !== 'string') return null;
    const token = rawHeader.startsWith('Bearer ') ? rawHeader.slice(7).trim() : rawHeader.trim();
    if (!token.startsWith('wak_') || !token.includes('.')) return null;

    const dotIdx = token.indexOf('.');
    const keyId = token.slice(4, dotIdx);
    const secret = token.slice(dotIdx + 1);
    if (!keyId || !secret) return null;

    const row = this.db.prepare(`
      SELECT ak.*, u.username, u.role, u.status AS user_status, u.rate_limit_per_min AS user_rate_limit,
             u.access_start_at AS user_access_start, u.access_end_at AS user_access_end
      FROM api_keys ak
      JOIN users u ON u.id = ak.user_id
      WHERE ak.key_id = ?
    `).get(keyId);

    if (!row) return null;
    const ok = await verifySecretToken(row.key_hash, secret);
    if (!ok) return null;

    this.db.prepare("UPDATE api_keys SET last_used_at = datetime('now') WHERE id = ?").run(row.id);

    return {
      apiKeyDbId: row.id,
      keyId: row.key_id,
      keyName: row.name,
      keyStatus: row.status,
      keyRateLimit: row.rate_limit_per_min,
      keyAccessStart: row.access_start_at,
      keyAccessEnd: row.access_end_at,
      userId: row.user_id,
      username: row.username,
      role: row.role,
      userStatus: row.user_status,
      userRateLimit: row.user_rate_limit,
      userAccessStart: row.user_access_start,
      userAccessEnd: row.user_access_end
    };
  }

  // -------------------- Endpoint Access & Rate Limiting --------------------

  checkEndpointControl({ userId = null, apiKeyDbId = null, method = 'GET', endpoint }) {
    const upperMethod = String(method || 'GET').toUpperCase();
    const rules = this.db.prepare('SELECT * FROM endpoint_rules').all();

    const matched = rules.filter((r) => {
      const mOk = r.method === '*' || r.method.toUpperCase() === upperMethod;
      if (!mOk || !this.pathMatchesPattern(r.endpoint_pattern, endpoint)) return false;
      if (r.subject_type === 'all') return true;
      if (r.subject_type === 'user' && userId && Number(r.subject_id) === Number(userId)) return true;
      if (r.subject_type === 'api_key' && apiKeyDbId && Number(r.subject_id) === Number(apiKeyDbId)) return true;
      return false;
    });

    if (matched.length === 0) {
      return { allowed: true, status: 'active', rateLimitPerMin: null };
    }

    // Revoked > Hold > Active
    for (const status of ['revoked', 'hold', 'active']) {
      const found = matched.find((r) => r.status === status);
      if (found) {
        return {
          allowed: found.status === 'active',
          status: found.status,
          code: `ENDPOINT_${found.status.toUpperCase()}`,
          rateLimitPerMin: found.rate_limit_per_min || null,
          reason: found.reason || null
        };
      }
    }

    return { allowed: true, status: 'active', rateLimitPerMin: null };
  }

  getEffectiveRateLimit({ userId, username, apiKeyRateLimit, userRateLimit, ip, ipRateLimit, endpoint, endpointRuleLimit }) {
    const candidates = [];
    if (apiKeyRateLimit) candidates.push(apiKeyRateLimit);
    if (userRateLimit) candidates.push(userRateLimit);
    if (ipRateLimit) candidates.push(ipRateLimit);
    if (endpointRuleLimit) candidates.push(endpointRuleLimit);

    const rules = this.db.prepare('SELECT * FROM rate_limit_rules').all();
    for (const r of rules) {
      if (r.scope_type === 'global' && r.scope_value === '*') candidates.push(r.max_requests);
      if (r.scope_type === 'user' && (r.scope_value === String(userId) || r.scope_value === username)) candidates.push(r.max_requests);
      if (r.scope_type === 'ip' && this.ipMatchesRule(ip, r.scope_value)) candidates.push(r.max_requests);
      if (r.scope_type === 'endpoint' && this.pathMatchesPattern(r.scope_value, endpoint)) candidates.push(r.max_requests);
    }

    return candidates.length > 0 ? Math.min(...candidates) : 100;
  }

  consumeRateLimit({ bucketKey, maxRequests, windowSeconds = 60 }) {
    const now = Date.now();
    const tx = this.db.transaction(() => {
      const row = this.db.prepare('SELECT * FROM rate_limit_counters WHERE bucket_key = ?').get(bucketKey);
      if (!row || row.reset_at <= now) {
        const resetAt = now + windowSeconds * 1000;
        this.db.prepare(`
          INSERT INTO rate_limit_counters (bucket_key, count, reset_at)
          VALUES (?, 1, ?)
          ON CONFLICT(bucket_key) DO UPDATE SET count = 1, reset_at = excluded.reset_at
        `).run(bucketKey, resetAt);
        return { allowed: true, count: 1, limit: maxRequests, remaining: Math.max(0, maxRequests - 1), resetAt };
      }

      if (row.count >= maxRequests) {
        return { allowed: false, count: row.count, limit: maxRequests, remaining: 0, resetAt: row.reset_at };
      }

      const next = row.count + 1;
      this.db.prepare('UPDATE rate_limit_counters SET count = ? WHERE bucket_key = ?').run(next, bucketKey);
      return { allowed: true, count: next, limit: maxRequests, remaining: Math.max(0, maxRequests - next), resetAt: row.reset_at };
    });

    return tx();
  }

  // -------------------- Logging & Audit History --------------------

  logRequest({ userId = null, username = null, apiKeyId = null, ip, endpoint, method, statusCode, responseTimeMs, browser, os, device, result }) {
    try {
      this.db.prepare(`
        INSERT INTO request_logs (created_at_ms, user_id, username, api_key_id, ip, endpoint, method, status_code, response_time_ms, browser, os, device, result)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        Date.now(),
        userId || null,
        username || null,
        apiKeyId || null,
        ip || '0.0.0.0',
        endpoint || '/',
        method || 'GET',
        statusCode || 200,
        Math.max(0, Math.round(responseTimeMs || 0)),
        browser || 'Unknown',
        os || 'Unknown',
        device || 'Unknown',
        result || 'allowed'
      );
    } catch (err) {
      console.error('Security log write failed:', err.message);
    }
  }

  pruneOldLogs(daysOverride = null) {
    try {
      const days = daysOverride || this.getLogRetentionDays();
      const cutoffMs = Date.now() - days * 24 * 60 * 60 * 1000;
      const res = this.db.prepare('DELETE FROM request_logs WHERE created_at_ms < ?').run(cutoffMs);
      this.db.prepare('DELETE FROM rate_limit_counters WHERE reset_at < ?').run(Date.now() - 3600000);
      return res.changes || 0;
    } catch {
      return 0;
    }
  }

  pruneExpiredSessions() {
    try {
      const res = this.db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now() - 86400000);
      return res.changes || 0;
    } catch {
      return 0;
    }
  }

  recordAdminHistory({ adminUser, action, targetType, targetId = null, reason = '', details = null, ip = null }) {
    this.db.prepare(`
      INSERT INTO admin_history (admin_user_id, admin_username, action, target_type, target_id, reason, details_json, ip)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      adminUser?.id || null,
      adminUser?.username || 'system',
      action,
      targetType,
      targetId != null ? String(targetId) : null,
      reason ? String(reason).slice(0, 500) : null,
      details ? JSON.stringify(details) : null,
      ip || null
    );
  }

  // -------------------- Admin Controls with Lockout Safety --------------------

  setUserStatus({ targetUserId, status, adminUser, reason = '', ip = null }) {
    if (!['active', 'hold', 'revoked'].includes(status)) throw new Error('Invalid status');
    const target = this.db.prepare('SELECT * FROM users WHERE id = ?').get(targetUserId);
    if (!target) throw new Error('User not found');

    if (adminUser && Number(target.id) === Number(adminUser.id) && status !== 'active') {
      throw new Error('Lockout protection: cannot hold or revoke your own admin account');
    }
    if (target.role === 'admin' && status !== 'active' && target.status === 'active' && this.getAdminCount() <= 1) {
      throw new Error('Lockout protection: cannot disable the last active admin');
    }

    this.db.prepare("UPDATE users SET status = ?, updated_at = datetime('now') WHERE id = ?").run(status, target.id);
    if (status !== 'active') {
      this.revokeUserSessions(target.id);
    }

    this.recordAdminHistory({
      adminUser,
      action: `user.${status}`,
      targetType: 'user',
      targetId: target.username,
      reason,
      ip
    });

    return this.getUserPublicById(target.id);
  }

  setUserLimits({ targetUserId, rateLimitPerMin, accessStartAt, accessEndAt, role = null, adminUser, reason = '', ip = null }) {
    const target = this.db.prepare('SELECT * FROM users WHERE id = ?').get(targetUserId);
    if (!target) throw new Error('User not found');

    if (role && role !== target.role) {
      if (!['admin', 'user'].includes(role)) throw new Error('Invalid role');
      if (adminUser && Number(target.id) === Number(adminUser.id) && role !== 'admin') {
        throw new Error('Lockout protection: cannot demote yourself');
      }
      if (target.role === 'admin' && role !== 'admin' && target.status === 'active' && this.getAdminCount() <= 1) {
        throw new Error('Lockout protection: cannot remove the last active admin');
      }
    }

    const nextRole = role || target.role;
    const enforceMfa = nextRole === 'admin' ? 1 : target.mfa_required;

    this.db.prepare(`
      UPDATE users
      SET role = ?, mfa_required = ?, rate_limit_per_min = ?, access_start_at = ?, access_end_at = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(
      nextRole,
      enforceMfa,
      rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null,
      accessStartAt || null,
      accessEndAt || null,
      target.id
    );

    this.recordAdminHistory({
      adminUser,
      action: 'user.update_limits',
      targetType: 'user',
      targetId: target.username,
      reason,
      details: { role: nextRole, rateLimitPerMin, accessStartAt, accessEndAt },
      ip
    });

    return this.getUserPublicById(target.id);
  }

  setApiKeyStatus({ keyId, status, adminUser, reason = '', ip = null }) {
    if (!['active', 'hold', 'revoked'].includes(status)) throw new Error('Invalid status');
    const keyRow = this.db.prepare('SELECT * FROM api_keys WHERE key_id = ?').get(keyId);
    if (!keyRow) throw new Error('API key not found');

    this.db.prepare("UPDATE api_keys SET status = ?, updated_at = datetime('now') WHERE id = ?").run(status, keyRow.id);
    this.recordAdminHistory({
      adminUser,
      action: `api_key.${status}`,
      targetType: 'api_key',
      targetId: keyId,
      reason,
      ip
    });
    return this.db.prepare('SELECT id, key_id, name, user_id, status, rate_limit_per_min, access_start_at, access_end_at, last_used_at, created_at FROM api_keys WHERE id = ?').get(keyRow.id);
  }

  upsertEndpointRule({ method = '*', endpointPattern, subjectType = 'all', subjectId = 0, status = 'active', rateLimitPerMin = null, adminUser, reason = '', ip = null }) {
    if (!endpointPattern || !['active', 'hold', 'revoked'].includes(status) || !['all', 'user', 'api_key'].includes(subjectType)) {
      throw new Error('Invalid endpoint rule parameters');
    }
    const cleanMethod = String(method || '*').toUpperCase();
    const numericSubject = subjectType === 'all' ? 0 : parseInt(subjectId, 10) || 0;

    // Prevent blocking admin security endpoints cleanly
    if ((status === 'hold' || status === 'revoked') && subjectType === 'all' && this.pathMatchesPattern(endpointPattern, '/admin/security')) {
      throw new Error('Lockout protection: cannot block /admin/security for all users');
    }

    this.db.prepare(`
      INSERT INTO endpoint_rules (method, endpoint_pattern, subject_type, subject_id, status, rate_limit_per_min, reason, updated_by, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
      ON CONFLICT(method, endpoint_pattern, subject_type, subject_id) DO UPDATE SET
        status = excluded.status,
        rate_limit_per_min = excluded.rate_limit_per_min,
        reason = excluded.reason,
        updated_by = excluded.updated_by,
        updated_at = datetime('now')
    `).run(
      cleanMethod,
      endpointPattern.trim(),
      subjectType,
      numericSubject,
      status,
      rateLimitPerMin ? parseInt(rateLimitPerMin, 10) : null,
      reason || null,
      adminUser?.username || 'system'
    );

    this.recordAdminHistory({
      adminUser,
      action: `endpoint.${status}`,
      targetType: 'endpoint_rule',
      targetId: `${cleanMethod} ${endpointPattern}`,
      reason,
      details: { subjectType, subjectId: numericSubject, rateLimitPerMin },
      ip
    });

    return this.db.prepare(`
      SELECT * FROM endpoint_rules WHERE method = ? AND endpoint_pattern = ? AND subject_type = ? AND subject_id = ?
    `).get(cleanMethod, endpointPattern.trim(), subjectType, numericSubject);
  }

  // -------------------- Admin Dashboard Queries --------------------

  getAdminOverview() {
    const startOfDayMs = new Date().setHours(0, 0, 0, 0);
    const fiveMinAgoMs = Date.now() - 5 * 60 * 1000;

    const connectedNow = this.db.prepare(`
      SELECT COUNT(DISTINCT ip) AS cnt FROM request_logs WHERE created_at_ms >= ?
    `).get(fiveMinAgoMs)?.cnt || 0;
    const requestsToday = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM request_logs WHERE created_at_ms >= ?
    `).get(startOfDayMs)?.cnt || 0;
    const blockedToday = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM request_logs WHERE created_at_ms >= ? AND status_code IN (403, 429)
    `).get(startOfDayMs)?.cnt || 0;
    const failedLoginsToday = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM request_logs WHERE created_at_ms >= ? AND endpoint LIKE '/api/auth/%' AND status_code IN (401, 403, 429)
    `).get(startOfDayMs)?.cnt || 0;
    const pendingIps = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM ip_rules WHERE status = 'pending'
    `).get()?.cnt || 0;

    return {
      connectedNow,
      requestsToday,
      blockedToday,
      failedLoginsToday,
      pendingIps,
      logRetentionDays: this.getLogRetentionDays(),
      ipControlEnabled: this.isIpControlEnabled()
    };
  }

  getConnectedNow() {
    const cutoff = Date.now() - 5 * 60 * 1000;
    return this.db.prepare(`
      SELECT
        ip,
        COALESCE(MAX(username), 'Anonymous') AS username,
        MAX(device) AS device,
        MAX(browser) AS browser,
        MAX(os) AS os,
        (SELECT endpoint FROM request_logs r2 WHERE r2.ip = request_logs.ip ORDER BY r2.created_at_ms DESC LIMIT 1) AS last_endpoint,
        COUNT(*) AS request_count,
        MAX(created_at) AS last_seen
      FROM request_logs
      WHERE created_at_ms >= ?
      GROUP BY ip
      ORDER BY MAX(created_at_ms) DESC
    `).all(cutoff);
  }

  getEndpointsOverview() {
    const sinceMs = Date.now() - 24 * 60 * 60 * 1000;
    const logUsage = this.db.prepare(`
      SELECT endpoint, method, COUNT(*) AS hits, GROUP_CONCAT(DISTINCT COALESCE(username, ip)) AS users
      FROM request_logs
      WHERE created_at_ms >= ?
      GROUP BY endpoint, method
      ORDER BY hits DESC
    `).all(sinceMs);

    const rules = this.db.prepare('SELECT * FROM endpoint_rules ORDER BY updated_at DESC').all();
    const publicEndpoints = this.db.prepare('SELECT * FROM public_endpoints ORDER BY path_pattern ASC').all();

    return {
      discovered: Array.from(this.knownEndpoints).sort(),
      usage: logUsage,
      rules,
      publicEndpoints
    };
  }

  searchLogs({ user = '', ip = '', endpoint = '', status = '', date = '', limit = 100 } = {}) {
    const where = [];
    const params = [];

    if (user) {
      where.push('username LIKE ?');
      params.push(`%${user}%`);
    }
    if (ip) {
      where.push('ip LIKE ?');
      params.push(`%${ip}%`);
    }
    if (endpoint) {
      where.push('endpoint LIKE ?');
      params.push(`%${endpoint}%`);
    }
    if (status) {
      where.push('status_code = ?');
      params.push(parseInt(status, 10));
    }
    if (date) {
      where.push('created_at LIKE ?');
      params.push(`${date}%`);
    }

    const sql = `
      SELECT id, created_at, username, api_key_id, ip, endpoint, method, status_code, response_time_ms, browser, os, device, result
      FROM request_logs
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY created_at_ms DESC
      LIMIT ?
    `;
    params.push(Math.min(500, Math.max(1, parseInt(limit, 10) || 100)));
    return this.db.prepare(sql).all(...params);
  }

  // -------------------- CLI Lockout Recovery Helper --------------------

  async restoreAccess({ username, ip = null, newPassword = null }) {
    const cleanUser = String(username || '').trim();
    const user = this.db.prepare('SELECT * FROM users WHERE username = ?').get(cleanUser);
    if (!user) throw new Error(`User "${cleanUser}" not found`);

    const tx = this.db.transaction(() => {
      this.db.prepare("UPDATE users SET status = 'active', role = 'admin', updated_at = datetime('now') WHERE id = ?").run(user.id);
      this.db.prepare('DELETE FROM auth_attempts').run();

      if (ip) {
        const cleanIp = this.validateIpOrCidr(ip);
        // Remove any blocking/holding rule covering this IP
        const allRules = this.db.prepare('SELECT * FROM ip_rules').all();
        for (const r of allRules) {
          if ((r.status === 'blocked' || r.status === 'hold') && this.ipMatchesRule(cleanIp, r.cidr_or_ip)) {
            this.db.prepare('DELETE FROM ip_rules WHERE id = ?').run(r.id);
          }
        }
        this.db.prepare(`
          INSERT INTO ip_rules (cidr_or_ip, status, label, created_by, updated_at)
          VALUES (?, 'allowed', 'Restored via CLI', 'cli', datetime('now'))
          ON CONFLICT(cidr_or_ip) DO UPDATE SET status = 'allowed', updated_at = datetime('now')
        `).run(cleanIp);
      }

      this.recordAdminHistory({
        adminUser: { id: user.id, username: user.username },
        action: 'cli.restore_access',
        targetType: 'user',
        targetId: user.username,
        reason: 'Server CLI lockout recovery',
        ip: ip || 'local-cli'
      });
    });
    tx();

    if (newPassword) {
      const hash = await hashPassword(newPassword);
      this.db.prepare("UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?").run(hash, user.id);
    }

    restrictPermissions(this.dbPath);
    return this.getUserPublicById(user.id);
  }
}

module.exports = SecurityService;
