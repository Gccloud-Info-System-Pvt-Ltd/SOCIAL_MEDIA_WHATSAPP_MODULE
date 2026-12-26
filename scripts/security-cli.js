#!/usr/bin/env node
/**
 * Server CLI for first-admin setup and lockout recovery.
 * Usage:
 *   node scripts/security-cli.js setup --username admin --password "..." [--ip 1.2.3.4]
 *   node scripts/security-cli.js restore-access --username admin [--ip 1.2.3.4] [--password "..."]
 *   node scripts/security-cli.js reset-mfa --username admin
 */

require('dotenv').config();
const readline = require('readline');
const SecurityService = require('../src/security/securityService');

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        args[key] = next;
        i++;
      } else {
        args[key] = true;
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

function promptLine(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || 'help';
  const security = new SecurityService();

  try {
    if (command === 'setup') {
      const username = args.username || (await promptLine('First admin username (default admin): ')) || 'admin';
      const password = args.password || (await promptLine('First admin password (min 8 chars): '));
      const ip = args.ip || null;

      if (security.hasAnyAdmin()) {
        console.log('ℹ️ An admin account already exists in SQLite. Use `restore-access` if locked out.');
      } else {
        const created = await security.createUser({
          username,
          password,
          role: 'admin',
          mfaRequired: true,
          reason: 'Initial CLI admin setup',
          adminUser: { id: null, username: 'cli-setup' },
          ip: ip || 'local-cli'
        });
        console.log(`✅ Created admin user "${created.username}" (id=${created.id}). TOTP MFA enrollment will be required at first login.`);
      }

      if (ip) {
        const rule = security.upsertIpRule({
          cidrOrIp: ip,
          status: 'allowed',
          label: 'Admin setup IP',
          adminUser: { id: null, username: 'cli-setup' },
          reason: 'Allowed via setup CLI'
        });
        console.log(`✅ Added Allowed IP rule: ${rule.cidr_or_ip}`);
      }
      return;
    }

    if (command === 'restore-access') {
      const username = args.username || 'admin';
      const ip = args.ip || null;
      const password = args.password || null;
      const restored = await security.restoreAccess({ username, ip, newPassword: password });
      console.log(`✅ Restored admin access for "${restored.username}"${ip ? ` and allowed IP ${ip}` : ''}.`);
      return;
    }

    if (command === 'reset-mfa') {
      const username = args.username;
      if (!username) throw new Error('--username is required');
      const user = security.db.prepare('SELECT * FROM users WHERE username = ?').get(username);
      if (!user) throw new Error(`User "${username}" not found`);
      security.db.prepare('DELETE FROM mfa_totp WHERE user_id = ?').run(user.id);
      security.db.prepare('DELETE FROM mfa_backup_codes WHERE user_id = ?').run(user.id);
      security.revokeUserSessions(user.id);
      security.recordAdminHistory({
        adminUser: { id: null, username: 'cli' },
        action: 'cli.reset_mfa',
        targetType: 'user',
        targetId: user.username,
        reason: 'MFA reset via server CLI'
      });
      console.log(`✅ Reset TOTP MFA for "${user.username}". They will be prompted to enroll a new authenticator QR at next login.`);
      return;
    }

    console.log('Usage:\n  node scripts/security-cli.js setup --username <user> --password <pass> [--ip <ip>]\n  node scripts/security-cli.js restore-access --username <user> [--ip <ip>] [--password <pass>]\n  node scripts/security-cli.js reset-mfa --username <user>');
  } finally {
    security.close();
  }
}

main().catch((err) => {
  console.error('❌ Security CLI error:', err.message);
  process.exit(1);
});
