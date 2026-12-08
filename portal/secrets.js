'use strict';

/**
 * Symmetric encryption for secrets stored in the database (GitHub App client
 * secret, per-tenant provider keys, integration credentials, runner tokens).
 * AES-256-GCM. The key comes from PLATFORM_SECRET, or a random key file in the
 * data dir (protects a casual read of the DB, not someone with the key file;
 * set PLATFORM_SECRET to keep it off disk).
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

let KEY = null;
function key() {
  if (KEY) return KEY;
  if (process.env.PLATFORM_SECRET) { KEY = crypto.createHash('sha256').update(process.env.PLATFORM_SECRET).digest(); return KEY; }
  const dir = process.env.PORTAL_DATA_DIR || '/data';
  const kf = path.join(dir, '.platform-key');
  try {
    fs.mkdirSync(dir, { recursive: true });
    if (!fs.existsSync(kf)) fs.writeFileSync(kf, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
    KEY = Buffer.from(fs.readFileSync(kf, 'utf8').trim(), 'hex');
  } catch (_) { KEY = crypto.createHash('sha256').update('trendai-demo-center-fallback').digest(); }
  return KEY;
}

/** Encrypt a string or object -> Buffer (iv|tag|ciphertext). */
function enc(value) {
  const plain = Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8');
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const data = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), data]);
}

/** Decrypt a Buffer -> string (or parsed JSON when asObject). */
function dec(buf, asObject) {
  if (!buf || buf.length < 29) return null;
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  try {
    const iv = b.subarray(0, 12), tag = b.subarray(12, 28), data = b.subarray(28);
    const d = crypto.createDecipheriv('aes-256-gcm', key(), iv);
    d.setAuthTag(tag);
    const out = Buffer.concat([d.update(data), d.final()]).toString('utf8');
    return asObject ? JSON.parse(out) : out;
  } catch (_) { return null; }
}

function mask(s) { s = String(s || ''); return s ? '••••' + s.slice(-4) : ''; }

module.exports = { enc, dec, mask };
