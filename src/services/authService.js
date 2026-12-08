/**
 * Authentication Service
 * Handles credential verification (env-configured admin) and HMAC-signed HttpOnly session tokens.
 */

const crypto = require('crypto');

const SESSION_COOKIE_NAME = 'wa_monitor_session';
const DEFAULT_SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const REMEMBER_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

class AuthService {
  constructor() {
    this.cookieName = SESSION_COOKIE_NAME;
    this.isProduction = process.env.NODE_ENV === 'production';

    // Use configured secret or generate ephemeral per-process secret in non-production
    this.sessionSecret = process.env.AUTH_SESSION_SECRET || process.env.SESSION_SECRET || '';
    if (!this.sessionSecret) {
      if (this.isProduction) {
        console.warn('⚠️ AUTH_SESSION_SECRET is not set in production; generating ephemeral session secret (sessions will reset on restart).');
      }
      this.sessionSecret = crypto.randomBytes(32).toString('hex');
    }

    this.adminUsername = (process.env.ADMIN_USERNAME || 'admin').trim();
    this.adminPasswordHash = process.env.ADMIN_PASSWORD_HASH || '';
    this.adminPasswordPlain = process.env.ADMIN_PASSWORD || '';

    // Pre-hash plaintext env password with a per-boot random salt so verification is always constant-time scrypt
    this._bootSalt = crypto.randomBytes(16).toString('hex');
    this._bootHash = this.adminPasswordPlain
      ? crypto.scryptSync(this.adminPasswordPlain, this._bootSalt, 64)
      : null;
  }

  /**
   * Whether admin credentials are configured in environment
   */
  isConfigured() {
    return Boolean(this.adminUsername && (this.adminPasswordHash || this._bootHash));
  }

  /**
   * Verify username and password in constant time
   * Supports ADMIN_PASSWORD_HASH ("scrypt:<salt>:<hex>") or ADMIN_PASSWORD.
   */
  verifyCredentials(username, password) {
    if (!this.isConfigured()) {
      return { valid: false, reason: 'not_configured' };
    }

    if (typeof username !== 'string' || typeof password !== 'string') {
      return { valid: false, reason: 'invalid_input' };
    }

    const inputUserBuf = Buffer.from(username.trim(), 'utf8');
    const expectedUserBuf = Buffer.from(this.adminUsername, 'utf8');
    const userMatches =
      inputUserBuf.length === expectedUserBuf.length &&
      crypto.timingSafeEqual(inputUserBuf, expectedUserBuf);

    let passwordMatches = false;
    if (this.adminPasswordHash && this.adminPasswordHash.startsWith('scrypt:')) {
      const parts = this.adminPasswordHash.split(':');
      if (parts.length === 3) {
        const [, salt, hashHex] = parts;
        const expectedBuf = Buffer.from(hashHex, 'hex');
        const derivedBuf = crypto.scryptSync(password, salt, expectedBuf.length);
        passwordMatches =
          derivedBuf.length === expectedBuf.length &&
          crypto.timingSafeEqual(derivedBuf, expectedBuf);
      }
    } else if (this._bootHash) {
      const derivedBuf = crypto.scryptSync(password, this._bootSalt, 64);
      passwordMatches =
        derivedBuf.length === this._bootHash.length &&
        crypto.timingSafeEqual(derivedBuf, this._bootHash);
    }

    if (!userMatches || !passwordMatches) {
      return { valid: false, reason: 'invalid_credentials' };
    }

    return {
      valid: true,
      user: {
        username: this.adminUsername,
        role: 'admin'
      }
    };
  }

  /**
   * Create an HMAC-SHA256 signed session token
   */
  createSessionToken(user, rememberMe = false) {
    const now = Date.now();
    const ttlMs = rememberMe ? REMEMBER_SESSION_TTL_MS : DEFAULT_SESSION_TTL_MS;
    const payload = {
      sub: user.username,
      role: user.role || 'admin',
      iat: now,
      exp: now + ttlMs,
      jti: crypto.randomBytes(12).toString('hex')
    };

    const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const signature = this._sign(encodedPayload);
    return {
      token: `${encodedPayload}.${signature}`,
      maxAgeMs: ttlMs,
      expiresAt: payload.exp
    };
  }

  /**
   * Verify a session token and return decoded payload or null
   */
  verifySessionToken(token) {
    if (!token || typeof token !== 'string') {
      return null;
    }

    const parts = token.split('.');
    if (parts.length !== 2) {
      return null;
    }

    const [encodedPayload, receivedSig] = parts;
    const expectedSig = this._sign(encodedPayload);

    const receivedBuf = Buffer.from(receivedSig, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (receivedBuf.length !== expectedBuf.length) {
      return null;
    }

    if (!crypto.timingSafeEqual(receivedBuf, expectedBuf)) {
      return null;
    }

    try {
      const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
      if (!payload || !payload.sub || typeof payload.exp !== 'number') {
        return null;
      }
      if (Date.now() > payload.exp) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  /**
   * Parse Cookie header into key/value map
   */
  parseCookies(cookieHeader) {
    const cookies = {};
    if (!cookieHeader || typeof cookieHeader !== 'string') {
      return cookies;
    }

    const pairs = cookieHeader.split(';');
    for (const pair of pairs) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) continue;
      const key = pair.slice(0, eqIdx).trim();
      const val = pair.slice(eqIdx + 1).trim();
      if (key) {
        try {
          cookies[key] = decodeURIComponent(val);
        } catch {
          cookies[key] = val;
        }
      }
    }
    return cookies;
  }

  /**
   * Extract authenticated session from an HTTP request or Socket handshake
   */
  getSessionFromRequest(req) {
    const cookieHeader = req?.headers?.cookie;
    const cookies = this.parseCookies(cookieHeader);
    const token = cookies[this.cookieName];
    return this.verifySessionToken(token);
  }

  /**
   * Build Set-Cookie options for Express res.cookie
   */
  getCookieOptions(req, maxAgeMs) {
    const isHttps =
      Boolean(req?.secure) ||
      req?.headers?.['x-forwarded-proto'] === 'https' ||
      process.env.COOKIE_SECURE === 'true';

    const options = {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      secure: isHttps
    };

    if (typeof maxAgeMs === 'number') {
      options.maxAge = maxAgeMs;
    }

    return options;
  }

  /**
   * Sanitize post-login redirect target to prevent open redirects
   */
  sanitizeRedirectTarget(target) {
    if (!target || typeof target !== 'string') {
      return '/table.html';
    }

    const trimmed = target.trim();
    if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
      return '/table.html';
    }

    // Avoid redirect loops back to login
    if (trimmed === '/login' || trimmed.startsWith('/login?') || trimmed === '/login.html') {
      return '/table.html';
    }

    return trimmed;
  }

  _sign(value) {
    return crypto
      .createHmac('sha256', this.sessionSecret)
      .update(value, 'utf8')
      .digest('base64url');
  }
}

module.exports = AuthService;
