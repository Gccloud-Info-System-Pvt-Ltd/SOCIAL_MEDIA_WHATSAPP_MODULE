/**
 * Authentication, MFA enrollment/verification, password reset, and session routes
 * backed by SecurityService (SQLite WAL + Argon2id + AES-256-GCM TOTP).
 */

const express = require('express');
const crypto = require('crypto');
const { getCookieOptions, requireCsrf, sanitizeRedirectTarget } = require('../security/securityMiddleware');

function buildReadOnlyMysqlLookup(dbService) {
  const tableName = process.env.MYSQL_USER_TABLE;
  if (!tableName || !dbService?.sequelize) return null;

  const userCol = process.env.MYSQL_USER_USERNAME_COL || 'username';
  const passCol = process.env.MYSQL_USER_PASSWORD_COL || 'password';
  const roleCol = process.env.MYSQL_USER_ROLE_COL || 'role';

  // Reject unsafe SQL identifiers in env config
  const identRe = /^[a-zA-Z0-9_]+$/;
  if (!identRe.test(tableName) || !identRe.test(userCol) || !identRe.test(passCol) || !identRe.test(roleCol)) {
    return null;
  }

  return async function mysqlReadOnlyLookup(username, plainPassword) {
    try {
      const [rows] = await dbService.sequelize.query(
        `SELECT \`${userCol}\` AS uname, \`${passCol}\` AS pass, \`${roleCol}\` AS urole FROM \`${tableName}\` WHERE \`${userCol}\` = ? LIMIT 1`,
        { replacements: [username] }
      );
      if (!rows || rows.length === 0) return null;
      const row = rows[0];
      const stored = String(row.pass || '');
      if (!stored) return null;

      // Support SHA-256 hex or Argon2/scrypt hashes in read-only legacy table without ever writing back to MySQL
      if (/^[a-f0-9]{64}$/i.test(stored)) {
        const digest = crypto.createHash('sha256').update(plainPassword, 'utf8').digest('hex');
        const ok = crypto.timingSafeEqual(Buffer.from(digest, 'hex'), Buffer.from(stored.toLowerCase(), 'hex'));
        return ok ? { username: row.uname, role: row.urole || 'user' } : null;
      }
      return null;
    } catch {
      return null;
    }
  };
}

function createAuthRouter(securityService, dbService = null) {
  const router = express.Router();
  const mysqlLookupFn = buildReadOnlyMysqlLookup(dbService);

  router.get('/me', (req, res) => {
    const session = req.securitySession || securityService.getSessionFromRequest(req);
    const hasAdmin = securityService.hasAnyAdmin();

    if (!session) {
      return res.json({
        success: true,
        authenticated: false,
        mfaPending: false,
        configured: hasAdmin,
        setupRequired: !hasAdmin,
        clientIp: req.clientIp || securityService.extractClientIp(req),
        user: null
      });
    }

    const fullyAuthenticated = !session.mfaRequired || session.mfaVerified;
    return res.json({
      success: true,
      authenticated: fullyAuthenticated,
      mfaPending: session.mfaRequired && !session.mfaVerified,
      mfaRequired: session.mfaRequired,
      mfaEnabled: session.mfaEnabled,
      mfaEnrollmentRequired: session.mfaRequired && !session.mfaEnabled,
      configured: hasAdmin,
      setupRequired: !hasAdmin,
      csrfToken: session.csrfToken,
      clientIp: req.clientIp || securityService.extractClientIp(req),
      user: {
        id: session.userId,
        username: session.username,
        role: session.role
      }
    });
  });

  router.post('/login', async (req, res) => {
    const { username, password, rememberMe, next } = req.body || {};

    if (!securityService.hasAnyAdmin()) {
      return res.status(503).json({
        success: false,
        code: 'SETUP_REQUIRED',
        error: 'No admin account has been initialized. Run `npm run security:setup` on the server first.'
      });
    }

    if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
      return res.status(400).json({ success: false, error: 'Username and password are required.' });
    }
    if (username.length > 128 || password.length > 256) {
      return res.status(400).json({ success: false, error: 'Invalid input length.' });
    }

    const clientIp = req.clientIp || securityService.extractClientIp(req);
    const authRes = await securityService.authenticateLogin({
      username: username.trim(),
      password,
      ip: clientIp,
      req,
      mysqlLookupFn
    });

    if (!authRes.ok) {
      if (authRes.retryAfterSec) {
        res.setHeader('Retry-After', String(authRes.retryAfterSec));
      }
      return res.status(authRes.status).json({
        success: false,
        code: authRes.code,
        error: authRes.error
      });
    }

    const { user } = authRes;
    const mfaVerified = !user.mfaRequired;
    const session = securityService.createSession({
      user,
      req,
      ip: clientIp,
      mfaVerified,
      rememberMe: Boolean(rememberMe)
    });

    res.cookie(
      securityService.cookieName,
      session.cookieValue,
      getCookieOptions(req, securityService, session.maxAgeMs)
    );

    const safeNext = sanitizeRedirectTarget(next);
    return res.json({
      success: true,
      mfaRequired: user.mfaRequired && !mfaVerified,
      mfaEnrollmentRequired: user.mfaRequired && !user.mfaEnabled,
      csrfToken: session.csrfToken,
      user: {
        id: user.id,
        username: user.username,
        role: user.role
      },
      redirectTo: mfaVerified ? safeNext : null,
      next: safeNext
    });
  });

  router.post('/mfa/setup', requireCsrf, async (req, res) => {
    try {
      const session = req.securitySession;
      if (!session) {
        return res.status(401).json({ success: false, error: 'Authentication required.' });
      }
      const result = await securityService.beginMfaEnrollment(session.userId);
      return res.json({
        success: true,
        qrDataUrl: result.qrDataUrl,
        manualKey: result.manualKey
      });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message || 'Unable to initialize MFA setup.' });
    }
  });

  router.post('/mfa/enable', requireCsrf, async (req, res) => {
    try {
      const session = req.securitySession;
      if (!session) {
        return res.status(401).json({ success: false, error: 'Authentication required.' });
      }
      const clientIp = req.clientIp || securityService.extractClientIp(req);
      const attemptKey = `${clientIp}:${session.userId}`;
      const limit = securityService.checkAuthAttemptLimit('mfa', attemptKey);
      if (!limit.allowed) {
        res.setHeader('Retry-After', String(limit.retryAfterSec));
        return res.status(429).json({
          success: false,
          code: 'RATE_LIMITED',
          error: `Too many failed MFA attempts. Try again in ${limit.retryAfterSec}s.`
        });
      }

      const { code, next } = req.body || {};
      if (!code || typeof code !== 'string') {
        return res.status(400).json({ success: false, error: '6-digit verification code is required.' });
      }

      try {
        const result = await securityService.completeMfaEnrollment({
          userId: session.userId,
          sessionId: session.sessionId,
          totpCode: code
        });
        securityService.clearAuthFailures('mfa', attemptKey);
        return res.json({
          success: true,
          backupCodes: result.backupCodes,
          redirectTo: sanitizeRedirectTarget(next)
        });
      } catch (innerErr) {
        securityService.recordAuthFailure('mfa', attemptKey);
        return res.status(401).json({ success: false, error: innerErr.message || 'Invalid authenticator code.' });
      }
    } catch {
      return res.status(400).json({ success: false, error: 'Failed to enable MFA.' });
    }
  });

  router.post('/mfa/verify', requireCsrf, async (req, res) => {
    const session = req.securitySession;
    if (!session) {
      return res.status(401).json({ success: false, error: 'Authentication required.' });
    }
    const { code, next } = req.body || {};
    if (!code || typeof code !== 'string') {
      return res.status(400).json({ success: false, error: 'Authenticator or backup code is required.' });
    }

    const clientIp = req.clientIp || securityService.extractClientIp(req);
    const result = await securityService.verifyMfaChallenge({
      userId: session.userId,
      sessionId: session.sessionId,
      code,
      ip: clientIp
    });

    if (!result.ok) {
      if (result.retryAfterSec) res.setHeader('Retry-After', String(result.retryAfterSec));
      return res.status(result.status).json({
        success: false,
        code: result.code,
        error: result.error
      });
    }

    return res.json({
      success: true,
      usedBackupCode: Boolean(result.usedBackupCode),
      redirectTo: sanitizeRedirectTarget(next)
    });
  });

  router.post('/password-reset', async (req, res) => {
    const { username, currentPassword, backupCode, newPassword } = req.body || {};
    const session = req.securitySession;

    if (currentPassword && session) {
      // Require CSRF header when using active cookie session
      const middlewareRes = await new Promise((resolve) => {
        requireCsrf(req, res, () => resolve('ok'));
      });
      if (middlewareRes !== 'ok') return;
    }

    if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 256) {
      return res.status(400).json({ success: false, error: 'New password must be 8-256 characters.' });
    }

    const targetUsername = session && currentPassword ? session.username : username;
    if (!targetUsername || typeof targetUsername !== 'string') {
      return res.status(400).json({ success: false, error: 'Username is required.' });
    }
    if (!currentPassword && !backupCode) {
      return res.status(400).json({ success: false, error: 'Provide current password or a backup code.' });
    }

    const clientIp = req.clientIp || securityService.extractClientIp(req);
    const result = await securityService.resetPasswordWithBackupOrCurrent({
      username: targetUsername,
      currentPassword: currentPassword || null,
      backupCode: backupCode || null,
      newPassword,
      ip: clientIp
    });

    if (!result.ok) {
      return res.status(result.status).json({ success: false, code: result.code, error: result.error });
    }

    res.clearCookie(securityService.cookieName, getCookieOptions(req, securityService));
    return res.json({
      success: true,
      message: 'Password updated. Please sign in again.'
    });
  });

  router.post('/logout', (req, res, next) => {
    if (req.securitySession) {
      return requireCsrf(req, res, next);
    }
    return next();
  }, (req, res) => {
    if (req.securitySession) {
      securityService.revokeSession(req.securitySession.sessionId);
    }
    res.clearCookie(securityService.cookieName, getCookieOptions(req, securityService));
    return res.json({ success: true });
  });

  return router;
}

module.exports = createAuthRouter;
