/**
 * Authentication Middleware
 * Protects UI routes (redirect to /login) and API/attachment routes (401 JSON).
 */

/**
 * Attach req.user if a valid session cookie is present
 */
function attachSession(authService) {
  return (req, res, next) => {
    const session = authService.getSessionFromRequest(req);
    if (session) {
      req.user = {
        username: session.sub,
        role: session.role || 'admin'
      };
    }
    next();
  };
}

/**
 * Require authentication for HTML pages (redirects to /login?next=...)
 */
function requirePageAuth(authService) {
  return (req, res, next) => {
    const session = authService.getSessionFromRequest(req);
    if (session) {
      req.user = { username: session.sub, role: session.role || 'admin' };
      return next();
    }

    const safeNext = authService.sanitizeRedirectTarget(req.originalUrl || req.url);
    return res.redirect(`/login?next=${encodeURIComponent(safeNext)}`);
  };
}

/**
 * Require authentication for API and protected resource endpoints (returns 401 JSON)
 */
function requireApiAuth(authService) {
  return (req, res, next) => {
    const session = authService.getSessionFromRequest(req);
    if (session) {
      req.user = { username: session.sub, role: session.role || 'admin' };
      return next();
    }

    return res.status(401).json({
      success: false,
      error: 'Authentication required',
      code: 'UNAUTHORIZED'
    });
  };
}

module.exports = {
  attachSession,
  requirePageAuth,
  requireApiAuth
};
