/**
 * Express & Socket.IO security middleware backed by SecurityService (SQLite WAL).
 * Enforces IP status (pending/allowed/hold/blocked), login + MFA, endpoint rules,
 * layered rate limits (global/user/IP/endpoint), CSRF protection, and sanitized request logging.
 */

const { safeEqualStrings } = require('./cryptoUtils');

const STATIC_ASSET_PREFIXES = ['/css/', '/js/', '/favicon.ico', '/admin/security.js'];

function isStaticAsset(pathname) {
  if (!pathname) return false;
  return STATIC_ASSET_PREFIXES.some((p) => (p.endsWith('/') ? pathname.startsWith(p) : pathname === p));
}

function isApiRequest(req) {
  if (req.path.startsWith('/api/') || req.path.startsWith('/webhook/')) return true;
  const accept = req.headers?.accept || '';
  return accept.includes('application/json') && !accept.includes('text/html');
}

function sanitizeRedirectTarget(target) {
  if (!target || typeof target !== 'string') return '/table.html';
  const trimmed = target.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return '/table.html';
  }
  if (trimmed === '/login' || trimmed.startsWith('/login?') || trimmed === '/login.html') {
    return '/table.html';
  }
  return trimmed;
}

function getCookieOptions(req, securityService, maxAgeMs) {
  const clientSocketIp = securityService.normalizeIp(req.socket?.remoteAddress || '');
  const forwardedProtoHttps =
    securityService.isTrustedProxy(clientSocketIp) &&
    String(req.headers?.['x-forwarded-proto'] || '').toLowerCase() === 'https';

  const isHttps =
    process.env.COOKIE_SECURE === 'false'
      ? false
      : Boolean(req?.secure) || forwardedProtoHttps || process.env.COOKIE_SECURE === 'true';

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

function renderDeniedHtml(title, message, statusCode) {
  const safeTitle = String(title || 'Access Denied').replace(/[<>&"]/g, '');
  const safeMsg = String(message || 'Forbidden').replace(/[<>&"]/g, '');
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${statusCode} — ${safeTitle}</title>
  <link rel="stylesheet" href="/css/styles.css">
  <style>
    body { min-height: 100vh; display: grid; place-items: center; padding: 24px; background: var(--bg-canvas, #f8fafc); font-family: system-ui, -apple-system, sans-serif; }
    .deny-card { max-width: 480px; width: 100%; background: var(--bg-surface, #fff); border: 1px solid var(--border-subtle, #e2e8f0); border-radius: 14px; padding: 28px; box-shadow: 0 12px 30px rgba(15, 23, 42, 0.08); }
    .deny-code { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: #fee2e2; color: #991b1b; margin-bottom: 12px; }
    .deny-card h1 { font-size: 20px; margin: 0 0 8px; color: var(--text-primary, #0f172a); }
    .deny-card p { font-size: 14px; line-height: 1.5; color: var(--text-secondary, #475569); margin: 0 0 18px; }
    .deny-card a { display: inline-block; padding: 9px 16px; border-radius: 8px; background: #0f766e; color: #fff; text-decoration: none; font-size: 13px; font-weight: 600; }
  </style>
</head>
<body>
  <div class="deny-card">
    <span class="deny-code">HTTP ${statusCode}</span>
    <h1>${safeTitle}</h1>
    <p>${safeMsg}</p>
    <a href="/login">Go to Sign In</a>
  </div>
</body>
</html>`;
}

function sendDenied(req, res, statusCode, code, title, message) {
  req._securityResult = code || `HTTP_${statusCode}`;
  if (isApiRequest(req)) {
    return res.status(statusCode).json({
      success: false,
      code,
      error: message
    });
  }
  return res.status(statusCode).send(renderDeniedHtml(title, message, statusCode));
}

function computeRateBuckets(securityService, { actorKey, userId, username, apiKeyRateLimit, userRateLimit, ip, ipRateLimit, endpoint, endpointRuleLimit }) {
  const rules = securityService.db.prepare('SELECT * FROM rate_limit_rules').all();

  const actorCandidates = [];
  if (apiKeyRateLimit) actorCandidates.push(apiKeyRateLimit);
  if (userRateLimit) actorCandidates.push(userRateLimit);
  if (ipRateLimit) actorCandidates.push(ipRateLimit);
  for (const r of rules) {
    if (r.scope_type === 'global' && r.scope_value === '*') actorCandidates.push(r.max_requests);
    if (r.scope_type === 'user' && (r.scope_value === String(userId) || r.scope_value === username)) actorCandidates.push(r.max_requests);
    if (r.scope_type === 'ip' && securityService.ipMatchesRule(ip, r.scope_value)) actorCandidates.push(r.max_requests);
  }
  const actorLimit = actorCandidates.length > 0 ? Math.min(...actorCandidates) : 100;

  const checks = [
    { bucketKey: `actor:${actorKey}`, maxRequests: actorLimit }
  ];

  const epCandidates = [];
  if (endpointRuleLimit) epCandidates.push({ key: endpoint, max: endpointRuleLimit });
  for (const r of rules) {
    if (r.scope_type === 'endpoint' && securityService.pathMatchesPattern(r.scope_value, endpoint)) {
      epCandidates.push({ key: r.scope_value, max: r.max_requests });
    }
  }
  for (const ep of epCandidates) {
    checks.push({ bucketKey: `ep:${actorKey}:${ep.key}`, maxRequests: ep.max });
  }

  return checks;
}

function createSecurityMiddleware(securityService) {
  return async function securityGateMiddleware(req, res, next) {
    try {
      const startTime = process.hrtime.bigint();
      const clientIp = securityService.extractClientIp(req);
      const clientUa = securityService.parseUserAgent(req);
      req.clientIp = clientIp;
      req.clientUa = clientUa;

      const pathname = req.path || '/';
      const staticAsset = isStaticAsset(pathname);

      // Fail closed on direct static fetch of admin_security.html if someone ever placed it in public
      if (pathname === '/admin_security.html' || pathname === '/admin/security.html') {
        return sendDenied(req, res, 403, 'DIRECT_ACCESS_FORBIDDEN', 'Forbidden', 'Use /admin/security.');
      }

      if (!staticAsset) {
        res.on('finish', () => {
          try {
            const elapsedMs = Number(process.hrtime.bigint() - startTime) / 1e6;
            const sess = req.securitySession;
            const keyCtx = req.securityApiKey;
            securityService.logRequest({
              userId: sess?.userId || keyCtx?.userId || null,
              username: sess?.username || keyCtx?.username || null,
              apiKeyId: keyCtx?.keyId || null,
              ip: clientIp,
              endpoint: pathname, // Never log query strings, passwords, tokens, or bodies
              method: req.method,
              statusCode: res.statusCode,
              responseTimeMs: elapsedMs,
              browser: clientUa.browser,
              os: clientUa.os,
              device: clientUa.device,
              result: req._securityResult || (res.statusCode < 400 ? 'allowed' : `status_${res.statusCode}`)
            });
          } catch {
            // Never crash request lifecycle on logging
          }
        });
      }

      if (staticAsset) {
        return next();
      }

      const isPublic = securityService.isPublicEndpoint(req.method, pathname);
      const ipControlEnabled = securityService.isIpControlEnabled();
      const ipCheck = ipControlEnabled ? securityService.checkIpAccess(clientIp) : { allowed: true, status: 'allowed', code: 'OK', matchedRule: null };
      req.ipCheck = ipCheck;

      // Explicitly blocked IPs are denied even on public endpoints except /health / /api/health
      if (ipControlEnabled && ipCheck.status === 'blocked' && pathname !== '/health' && pathname !== '/api/health') {
        return sendDenied(req, res, 403, 'IP_BLOCKED', 'IP Blocked', 'Your IP address has been blocked by an administrator.');
      }

      // Parse session cookie or API key if supplied (useful on both /api/auth/me and protected routes)
      const session = securityService.getSessionFromRequest(req);
      let apiKeyCtx = null;
      if (!session) {
        const authHeader = req.headers?.authorization || req.headers?.['x-api-key'];
        if (authHeader) {
          apiKeyCtx = await securityService.verifyApiKey(authHeader);
        }
      }
      req.securitySession = session;
      req.securityApiKey = apiKeyCtx;
      req.authUser = session
        ? { id: session.userId, username: session.username, role: session.role, mfaVerified: session.mfaVerified, via: 'session' }
        : apiKeyCtx
          ? { id: apiKeyCtx.userId, username: apiKeyCtx.username, role: apiKeyCtx.role, mfaVerified: true, via: 'api_key', keyId: apiKeyCtx.keyId }
          : null;

      let epCheck = { allowed: true, status: 'active', rateLimitPerMin: null };

      if (!isPublic) {
        // 1. Strict IP allowlist check on all protected endpoints
        if (ipControlEnabled && !ipCheck.allowed) {
          const msg =
            ipCheck.status === 'hold'
              ? 'Your IP address is currently on hold.'
              : ipCheck.status === 'blocked'
                ? 'Your IP address is blocked.'
                : `Your IP (${clientIp}) is pending administrator approval.`;
          return sendDenied(req, res, 403, ipCheck.code, 'IP Approval Required', msg);
        }

        // 2. Require authenticated session or valid API key
        if (!session && !apiKeyCtx) {
          req._securityResult = 'UNAUTHENTICATED';
          if (isApiRequest(req)) {
            return res.status(401).json({ success: false, code: 'UNAUTHENTICATED', error: 'Authentication required' });
          }
          const nextTarget = sanitizeRedirectTarget(req.originalUrl || pathname);
          return res.redirect(`/login?next=${encodeURIComponent(nextTarget)}`);
        }

        // 3. Account status & scheduled access date checks
        if (session) {
          if (session.userStatus !== 'active') {
            securityService.revokeSession(session.sessionId);
            return sendDenied(req, res, 403, `USER_${session.userStatus.toUpperCase()}`, 'Account Disabled', `Your account status is ${session.userStatus}.`);
          }
          const win = securityService.isWithinAccessWindow(session.accessStartAt, session.accessEndAt);
          if (!win.ok) {
            return sendDenied(req, res, 403, win.reason.toUpperCase(), 'Access Window Restricted', 'Your account is outside its permitted access dates.');
          }
          // 4. Enforce MFA when required (all admins + MFA-enabled/required users)
          if (session.mfaRequired && !session.mfaVerified) {
            req._securityResult = 'MFA_REQUIRED';
            if (isApiRequest(req)) {
              return res.status(403).json({
                success: false,
                code: session.mfaEnabled ? 'MFA_REQUIRED' : 'MFA_ENROLLMENT_REQUIRED',
                error: session.mfaEnabled
                  ? 'Two-factor verification is required.'
                  : 'Two-factor authentication enrollment is required.'
              });
            }
            const nextTarget = sanitizeRedirectTarget(req.originalUrl || pathname);
            return res.redirect(`/login?mfa=1&next=${encodeURIComponent(nextTarget)}`);
          }
        } else if (apiKeyCtx) {
          if (apiKeyCtx.userStatus !== 'active') {
            return sendDenied(req, res, 403, `USER_${apiKeyCtx.userStatus.toUpperCase()}`, 'Account Disabled', `Account status is ${apiKeyCtx.userStatus}.`);
          }
          if (apiKeyCtx.keyStatus !== 'active') {
            return sendDenied(req, res, 403, `API_KEY_${apiKeyCtx.keyStatus.toUpperCase()}`, 'API Key Restricted', `API key status is ${apiKeyCtx.keyStatus}.`);
          }
          const uWin = securityService.isWithinAccessWindow(apiKeyCtx.userAccessStart, apiKeyCtx.userAccessEnd);
          const kWin = securityService.isWithinAccessWindow(apiKeyCtx.keyAccessStart, apiKeyCtx.keyAccessEnd);
          if (!uWin.ok || !kWin.ok) {
            return sendDenied(req, res, 403, 'ACCESS_WINDOW_EXPIRED', 'Access Window Restricted', 'Access is outside configured start/end dates.');
          }
        }

        // 5. Endpoint access rules (active / hold / revoked per user, API key, endpoint)
        epCheck = securityService.checkEndpointControl({
          userId: req.authUser.id,
          apiKeyDbId: apiKeyCtx?.apiKeyDbId || null,
          method: req.method,
          endpoint: pathname
        });
        if (!epCheck.allowed) {
          return sendDenied(
            req,
            res,
            403,
            epCheck.code,
            'Endpoint Access Restricted',
            epCheck.status === 'revoked'
              ? 'Your access to this endpoint has been revoked.'
              : 'Your access to this endpoint is currently on hold.'
          );
        }
      }

      // 6. Rate limiting (100 req/min default; adjustable per user, IP, endpoint)
      const actorKey = req.authUser
        ? (apiKeyCtx ? `key:${apiKeyCtx.keyId}` : `user:${req.authUser.id}`)
        : `ip:${clientIp}`;

      const rateChecks = computeRateBuckets(securityService, {
        actorKey,
        userId: req.authUser?.id || null,
        username: req.authUser?.username || null,
        apiKeyRateLimit: apiKeyCtx?.keyRateLimit || null,
        userRateLimit: session?.userRateLimit || apiKeyCtx?.userRateLimit || null,
        ip: clientIp,
        ipRateLimit: ipCheck?.matchedRule?.rate_limit_per_min || null,
        endpoint: pathname,
        endpointRuleLimit: epCheck?.rateLimitPerMin || null
      });

      let lowestRemaining = Infinity;
      let reportLimit = 100;
      for (const rc of rateChecks) {
        const result = securityService.consumeRateLimit({
          bucketKey: rc.bucketKey,
          maxRequests: rc.maxRequests,
          windowSeconds: 60
        });
        if (result.remaining < lowestRemaining) {
          lowestRemaining = result.remaining;
          reportLimit = result.limit;
        }
        if (!result.allowed) {
          const retryAfter = Math.max(1, Math.ceil((result.resetAt - Date.now()) / 1000));
          res.setHeader('Retry-After', String(retryAfter));
          res.setHeader('X-RateLimit-Limit', String(result.limit));
          res.setHeader('X-RateLimit-Remaining', '0');
          req._securityResult = 'RATE_LIMITED';
          if (isApiRequest(req)) {
            return res.status(429).json({
              success: false,
              code: 'RATE_LIMITED',
              error: `Rate limit exceeded (${result.limit} req/min). Retry in ${retryAfter}s.`
            });
          }
          return res.status(429).send(renderDeniedHtml('Too Many Requests', `Rate limit exceeded (${result.limit} requests/min). Retry in ${retryAfter} seconds.`, 429));
        }
      }

      if (Number.isFinite(lowestRemaining)) {
        res.setHeader('X-RateLimit-Limit', String(reportLimit));
        res.setHeader('X-RateLimit-Remaining', String(lowestRemaining));
      }

      return next();
    } catch (err) {
      // Fail closed on unexpected security check errors
      req._securityResult = 'SECURITY_CHECK_ERROR';
      if (isApiRequest(req)) {
        return res.status(403).json({ success: false, code: 'SECURITY_ERROR', error: 'Protected access check failed.' });
      }
      return res.status(403).send(renderDeniedHtml('Access Denied', 'Protected access check failed.', 403));
    }
  };
}

function requireAdmin(req, res, next) {
  if (!req.authUser || req.authUser.role !== 'admin') {
    return sendDenied(req, res, 403, 'ADMIN_REQUIRED', 'Administrator Required', 'Administrator privileges are required for this resource.');
  }
  if (req.authUser.via === 'session' && !req.authUser.mfaVerified) {
    return sendDenied(req, res, 403, 'MFA_REQUIRED', 'MFA Required', 'Administrator MFA verification is required.');
  }
  return next();
}

function requireCsrf(req, res, next) {
  const method = String(req.method || 'GET').toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    return next();
  }
  // Bearer / X-API-Key clients are non-cookie and not subject to browser CSRF
  if (req.securityApiKey && !req.securitySession) {
    return next();
  }
  if (!req.securitySession) {
    return res.status(403).json({ success: false, code: 'CSRF_MISSING_SESSION', error: 'Active session required.' });
  }
  const supplied = req.headers?.['x-csrf-token'] || req.body?._csrf || '';
  if (!supplied || !safeEqualStrings(String(supplied), String(req.securitySession.csrfToken))) {
    return res.status(403).json({ success: false, code: 'INVALID_CSRF_TOKEN', error: 'Invalid or missing CSRF token.' });
  }
  return next();
}

module.exports = {
  createSecurityMiddleware,
  requireAdmin,
  requireCsrf,
  getCookieOptions,
  sanitizeRedirectTarget
};
