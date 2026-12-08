/**
 * Authentication Routes
 * Provides login, logout, and session status endpoints.
 */

const express = require('express');
const rateLimit = require('express-rate-limit');

function createAuthRouter(authService) {
  const router = express.Router();

  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: 'Too many login attempts. Please wait 15 minutes and try again.',
      code: 'RATE_LIMITED'
    }
  });

  /**
   * Check current authentication state and whether admin credentials are configured
   * GET /api/auth/me
   */
  router.get('/me', (req, res) => {
    const session = authService.getSessionFromRequest(req);
    res.json({
      success: true,
      authenticated: Boolean(session),
      configured: authService.isConfigured(),
      user: session ? { username: session.sub, role: session.role || 'admin' } : null
    });
  });

  /**
   * Authenticate admin user and issue signed HttpOnly session cookie
   * POST /api/auth/login
   */
  router.post('/login', loginLimiter, (req, res) => {
    const body = req.body || {};
    const { username, password, rememberMe = false, next } = body;

    if (!authService.isConfigured()) {
      return res.status(503).json({
        success: false,
        error: 'Authentication is not configured on this server. Set ADMIN_USERNAME and ADMIN_PASSWORD in your environment.',
        code: 'AUTH_NOT_CONFIGURED'
      });
    }

    if (!username || !password) {
      return res.status(400).json({
        success: false,
        error: 'Username and password are required.',
        code: 'MISSING_CREDENTIALS'
      });
    }

    const result = authService.verifyCredentials(username, password);
    if (!result.valid) {
      return res.status(401).json({
        success: false,
        error: 'Invalid username or password.',
        code: 'INVALID_CREDENTIALS'
      });
    }

    const { token, maxAgeMs, expiresAt } = authService.createSessionToken(result.user, Boolean(rememberMe));
    res.cookie(authService.cookieName, token, authService.getCookieOptions(req, maxAgeMs));

    return res.json({
      success: true,
      user: result.user,
      expiresAt,
      redirectTo: authService.sanitizeRedirectTarget(next)
    });
  });

  /**
   * Clear session cookie and log out
   * POST /api/auth/logout
   */
  router.post('/logout', (req, res) => {
    res.clearCookie(authService.cookieName, authService.getCookieOptions(req));
    return res.json({
      success: true,
      message: 'Signed out successfully'
    });
  });

  return router;
}

module.exports = createAuthRouter;
