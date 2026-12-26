/**
 * Dedicated SQLite security store (WAL mode, restricted 0600 permissions, outside src/public).
 * Stores ONLY security state — MySQL remains untouched.
 */

const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

function resolveSecurityDbPath(customPath = null) {
  const configured = customPath || process.env.SECURITY_DB_PATH || path.join(process.cwd(), 'data', 'security.sqlite');
  const resolved = path.resolve(configured);
  const publicDir = path.resolve(process.cwd(), 'src', 'public');
  const publicWithSep = publicDir.endsWith(path.sep) ? publicDir : `${publicDir}${path.sep}`;
  if (resolved === publicDir || resolved.startsWith(publicWithSep)) {
    throw new Error('SECURITY_DB_PATH must not reside inside src/public');
  }
  return resolved;
}

function restrictPermissions(dbPath) {
  try {
    fs.chmodSync(path.dirname(dbPath), 0o700);
  } catch {}
  for (const suffix of ['', '-wal', '-shm']) {
    const filePath = `${dbPath}${suffix}`;
    if (fs.existsSync(filePath)) {
      try {
        fs.chmodSync(filePath, 0o600);
      } catch {}
    }
  }
}

function openSecurityDatabase(customPath = null) {
  const dbPath = resolveSecurityDbPath(customPath);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });

  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('synchronous = NORMAL');
  db.pragma('busy_timeout = 5000');

  initializeSchema(db);
  restrictPermissions(dbPath);

  return { db, dbPath };
}

function initializeSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL CHECK(role IN ('admin', 'user')) DEFAULT 'user',
      status TEXT NOT NULL CHECK(status IN ('active', 'hold', 'revoked')) DEFAULT 'active',
      password_hash TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'local',
      mfa_required INTEGER NOT NULL DEFAULT 0,
      rate_limit_per_min INTEGER NULL,
      access_start_at TEXT NULL,
      access_end_at TEXT NULL,
      last_login_at TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS mfa_totp (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      secret_encrypted TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0,
      verified_at TEXT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS mfa_backup_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      used_at TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_backup_user ON mfa_backup_codes(user_id);

    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key_id TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      key_hash TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active', 'hold', 'revoked')) DEFAULT 'active',
      rate_limit_per_min INTEGER NULL,
      access_start_at TEXT NULL,
      access_end_at TEXT NULL,
      last_used_at TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS ip_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      cidr_or_ip TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL CHECK(status IN ('pending', 'allowed', 'hold', 'blocked')) DEFAULT 'pending',
      label TEXT NULL,
      rate_limit_per_min INTEGER NULL,
      first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
      last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
      created_by TEXT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_ip_rules_status ON ip_rules(status);

    CREATE TABLE IF NOT EXISTS public_endpoints (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      method TEXT NOT NULL,
      path_pattern TEXT NOT NULL,
      description TEXT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(method, path_pattern)
    );

    CREATE TABLE IF NOT EXISTS endpoint_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      method TEXT NOT NULL DEFAULT '*',
      endpoint_pattern TEXT NOT NULL,
      subject_type TEXT NOT NULL CHECK(subject_type IN ('all', 'user', 'api_key')) DEFAULT 'all',
      subject_id INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL CHECK(status IN ('active', 'hold', 'revoked')) DEFAULT 'active',
      rate_limit_per_min INTEGER NULL,
      reason TEXT NULL,
      updated_by TEXT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(method, endpoint_pattern, subject_type, subject_id)
    );

    CREATE TABLE IF NOT EXISTS rate_limit_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scope_type TEXT NOT NULL CHECK(scope_type IN ('global', 'user', 'ip', 'endpoint')),
      scope_value TEXT NOT NULL,
      max_requests INTEGER NOT NULL DEFAULT 100,
      window_seconds INTEGER NOT NULL DEFAULT 60,
      updated_by TEXT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(scope_type, scope_value)
    );

    CREATE TABLE IF NOT EXISTS rate_limit_counters (
      bucket_key TEXT PRIMARY KEY,
      count INTEGER NOT NULL DEFAULT 0,
      reset_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS auth_attempts (
      bucket_key TEXT PRIMARY KEY,
      failures INTEGER NOT NULL DEFAULT 0,
      first_failure_at INTEGER NOT NULL,
      locked_until INTEGER NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      csrf_token TEXT NOT NULL,
      ip TEXT NOT NULL,
      user_agent TEXT NULL,
      browser TEXT NULL,
      os TEXT NULL,
      device TEXT NULL,
      mfa_verified INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER NOT NULL,
      revoked_at TEXT NULL,
      last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS request_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      created_at_ms INTEGER NOT NULL,
      user_id INTEGER NULL,
      username TEXT NULL,
      api_key_id TEXT NULL,
      ip TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      method TEXT NOT NULL,
      status_code INTEGER NOT NULL,
      response_time_ms INTEGER NOT NULL,
      browser TEXT NULL,
      os TEXT NULL,
      device TEXT NULL,
      result TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_req_logs_time ON request_logs(created_at_ms);
    CREATE INDEX IF NOT EXISTS idx_req_logs_ip ON request_logs(ip);
    CREATE INDEX IF NOT EXISTS idx_req_logs_user ON request_logs(username);
    CREATE INDEX IF NOT EXISTS idx_req_logs_endpoint ON request_logs(endpoint);

    CREATE TABLE IF NOT EXISTS admin_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      admin_user_id INTEGER NULL,
      admin_username TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NULL,
      reason TEXT NULL,
      details_json TEXT NULL,
      ip TEXT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_admin_history_time ON admin_history(created_at);

    CREATE TABLE IF NOT EXISTS security_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  seedDefaults(db);
}

function seedDefaults(db) {
  const defaultPublic = [
    ['GET', '/login', 'Login HTML page'],
    ['GET', '/login.html', 'Login HTML alias'],
    ['GET', '/api/auth/me', 'Session inspection endpoint'],
    ['POST', '/api/auth/login', 'Credential login endpoint'],
    ['POST', '/api/auth/logout', 'Logout endpoint'],
    ['POST', '/api/auth/mfa/verify', 'TOTP MFA verification'],
    ['POST', '/api/auth/mfa/setup', 'Initial TOTP MFA enrollment for authenticated session'],
    ['POST', '/api/auth/mfa/enable', 'Complete initial TOTP MFA enrollment for authenticated session'],
    ['POST', '/api/auth/password-reset', 'Password reset endpoint (backup code or authenticated)'],
    ['GET', '/health', 'Basic health probe'],
    ['GET', '/api/health', 'API health probe'],
    ['GET', '/live', 'Liveness probe'],
    ['POST', '/webhook/wasender', 'WaSender incoming webhook receiver'],
    ['GET', '/webhook/health', 'Webhook health probe'],
    ['GET', '/webhook/status', 'Webhook configuration summary'],
    ['GET', '/css/*', 'Public stylesheets for login & UI shell'],
    ['GET', '/js/ui-shell.js', 'Shared UI shell script'],
    ['GET', '/favicon.ico', 'Browser favicon']
  ];

  const insertPub = db.prepare(`
    INSERT OR IGNORE INTO public_endpoints (method, path_pattern, description, enabled)
    VALUES (?, ?, ?, 1)
  `);
  for (const row of defaultPublic) {
    insertPub.run(...row);
  }

  // Default 100 req/min rate limit rule
  db.prepare(`
    INSERT OR IGNORE INTO rate_limit_rules (scope_type, scope_value, max_requests, window_seconds, updated_by)
    VALUES ('global', '*', 100, 60, 'system')
  `).run();

  // Default retention = 30 days & IP control enabled
  db.prepare(`
    INSERT OR IGNORE INTO security_settings (key, value) VALUES ('log_retention_days', ?)
  `).run(String(parseInt(process.env.SECURITY_LOG_RETENTION_DAYS || '30', 10) || 30));
  db.prepare(`
    INSERT OR IGNORE INTO security_settings (key, value) VALUES ('ip_control_enabled', '1')
  `).run();

  // Seed loopback IPs as allowed by default so local machine / health checks never self-lock on boot
  const insertIp = db.prepare(`
    INSERT OR IGNORE INTO ip_rules (cidr_or_ip, status, label, created_by)
    VALUES (?, 'allowed', ?, 'system')
  `);
  insertIp.run('127.0.0.1', 'Local IPv4 loopback');
  insertIp.run('::1', 'Local IPv6 loopback');
}

module.exports = {
  openSecurityDatabase,
  resolveSecurityDbPath,
  restrictPermissions
};
