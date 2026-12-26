/**
 * Cryptographic utilities using well-known libraries (argon2, otplib, qrcode, Node crypto AES-256-GCM).
 * Never stores plaintext secrets in SQLite; encryption keys come strictly from environment variables.
 */

const crypto = require('crypto');
const argon2 = require('argon2');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');

authenticator.options = {
  step: 30,
  window: 1,
  digits: 6
};

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1
};

function getEncryptionKeyBuffer() {
  const raw = (process.env.SECURITY_ENCRYPTION_KEY || '').trim();
  if (!raw || /^(your_|change_this|placeholder|replace_with)/i.test(raw)) {
    throw new Error('SECURITY_ENCRYPTION_KEY is missing or placeholder in .env');
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, 'hex');
  }
  return crypto.createHash('sha256').update(raw, 'utf8').digest();
}

function getSessionSigningSecret() {
  const raw = (process.env.AUTH_SESSION_SECRET || process.env.SESSION_SECRET || '').trim();
  if (raw && !/^(your_|change_this|placeholder|replace_with)/i.test(raw)) {
    return raw;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('AUTH_SESSION_SECRET must be set to a strong non-placeholder secret in production');
  }
  if (!global.__ephemeralSecuritySessionSecret) {
    global.__ephemeralSecuritySessionSecret = crypto.randomBytes(32).toString('hex');
  }
  return global.__ephemeralSecuritySessionSecret;
}

async function hashPassword(plainText) {
  if (!plainText || typeof plainText !== 'string' || plainText.length < 8) {
    throw new Error('Password must be at least 8 characters');
  }
  return argon2.hash(plainText, ARGON2_OPTIONS);
}

async function verifyPassword(storedHash, plainText) {
  if (!storedHash || !plainText || typeof storedHash !== 'string' || typeof plainText !== 'string') {
    return false;
  }
  if (!storedHash.startsWith('$argon2id$')) {
    return false;
  }
  try {
    return await argon2.verify(storedHash, plainText);
  } catch {
    return false;
  }
}

async function hashSecretToken(plainText) {
  return argon2.hash(String(plainText), ARGON2_OPTIONS);
}

async function verifySecretToken(storedHash, plainText) {
  if (!storedHash || !plainText) return false;
  try {
    return await argon2.verify(storedHash, String(plainText));
  } catch {
    return false;
  }
}

function encryptText(plainText) {
  const key = getEncryptionKeyBuffer();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptText(payload) {
  if (!payload || typeof payload !== 'string' || !payload.startsWith('enc:v1:')) {
    throw new Error('Invalid encrypted payload format');
  }
  const parts = payload.split(':');
  if (parts.length !== 5) {
    throw new Error('Malformed encrypted payload');
  }
  const [, , ivHex, tagHex, cipherHex] = parts;
  const key = getEncryptionKeyBuffer();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const plain = Buffer.concat([decipher.update(Buffer.from(cipherHex, 'hex')), decipher.final()]);
  return plain.toString('utf8');
}

function generateTotpSecret() {
  return authenticator.generateSecret(20);
}

function buildTotpUri(username, secret, issuer = 'WA Capture Security') {
  return authenticator.keyuri(username, issuer, secret);
}

async function generateTotpQrDataUrl(otpauthUri) {
  return QRCode.toDataURL(otpauthUri, { width: 220, margin: 1 });
}

function verifyTotpToken(secret, token) {
  if (!secret || !token) return false;
  const normalized = String(token).replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return false;
  return authenticator.check(normalized, secret);
}

function generateBackupCodes(count = 10) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const codes = [];
  for (let i = 0; i < count; i++) {
    let raw = '';
    const bytes = crypto.randomBytes(8);
    for (let j = 0; j < 8; j++) {
      raw += alphabet[bytes[j] % alphabet.length];
    }
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
  }
  return codes;
}

function generateApiKeyMaterial() {
  const keyId = crypto.randomBytes(6).toString('hex');
  const secret = crypto.randomBytes(24).toString('base64url');
  return {
    keyId,
    secret,
    fullKey: `wak_${keyId}.${secret}`
  };
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function signSessionValue(value) {
  return crypto.createHmac('sha256', getSessionSigningSecret()).update(String(value), 'utf8').digest('base64url');
}

function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

module.exports = {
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
  safeEqualStrings,
  getEncryptionKeyBuffer
};
