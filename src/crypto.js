// crypto.js — the cryptographic core of the password manager.
//
// Design goals:
//   * Zero third-party dependencies — only Node's audited built-in `crypto`.
//   * Authenticated encryption everywhere (AES-256-GCM): tampering is detected,
//     not silently accepted.
//   * A strong KDF (PBKDF2-HMAC-SHA256 by default; scrypt optional) so a stolen
//     vault file is expensive to brute-force. PBKDF2 is the default because it is
//     available identically on Node, WebCrypto, and iOS (cross-device vaults).
//   * Envelope encryption: the master password never directly encrypts your data.
//     It derives a *master key* that only wraps a random *data-encryption key (DEK)*.
//     The DEK encrypts the items. Changing the master password re-wraps the DEK;
//     it never re-encrypts your data.
//
// Nothing in here reads or writes files, prompts, or logs. It is pure functions
// over buffers so it can be unit-tested in isolation.

import crypto from 'node:crypto';

// ---------------------------------------------------------------------------
// KDF (key derivation) — scrypt
// ---------------------------------------------------------------------------

// Defaults for a NEW vault. Stored inside the vault so they can be upgraded
// later without breaking existing vaults.
//
// PBKDF2-HMAC-SHA256 is the default because it is available identically in
// Node, WebCrypto (the Chrome extension), and iOS/CryptoKit — so ONE encrypted
// vault can be unlocked on every device. 650k iterations matches modern
// guidance. scrypt is still supported (algo:'scrypt') for desktop-only vaults
// that want a memory-hard KDF.
export const KDF_DEFAULTS = Object.freeze({
  algo: 'pbkdf2',
  iterations: 650000,
  hash: 'sha256',
  keylen: 32, // 256-bit key for AES-256
});

// scrypt refuses to run if it would use more than `maxmem` bytes. Give it
// generous headroom above the theoretical 128*N*r requirement.
function maxmemFor({ N, r }) {
  return Math.max(64 * 1024 * 1024, 128 * N * r * 2);
}

/**
 * Derive the 256-bit master key from the master password and the vault's stored
 * KDF params. Branches on kdf.algo so the same vault format works whether it was
 * created with PBKDF2 (portable) or scrypt (memory-hard, desktop).
 * @param {string} password - master password (plain text, in memory only)
 * @param {Buffer} salt - random per-vault salt
 * @param {object} kdf - KDF parameters from the vault
 * @returns {Buffer} 32-byte master key
 */
export function deriveMasterKey(password, salt, kdf = KDF_DEFAULTS) {
  const params = { ...KDF_DEFAULTS, ...kdf };
  const pw = Buffer.from(password, 'utf8');

  // Bound the parameters. KDF params live in plaintext in the vault; an untrusted
  // (imported/synced) vault must not be able to trigger a CPU/RAM DoS on unlock,
  // and a keylen != 32 would silently produce a non-AES-256 key.
  const keylen = params.keylen ?? 32;
  if (keylen !== 32) throw new Error('unsupported KDF keylen (must be 32)');

  if (params.algo === 'scrypt') {
    const { N, r, p } = params;
    if (!Number.isInteger(N) || (N & (N - 1)) !== 0) throw new Error('scrypt N must be a power of two');
    if (N > 1 << 20 || r > 32 || p > 16) throw new Error('scrypt parameters exceed safe bounds');
    return crypto.scryptSync(pw, salt, keylen, { N, r, p, maxmem: maxmemFor({ N, r }) });
  }

  if (params.algo !== 'pbkdf2') throw new Error(`unsupported KDF algo "${params.algo}"`);
  const { iterations, hash } = params;
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 10000000)
    throw new Error('pbkdf2 iterations out of allowed range');
  if (!['sha256', 'sha512'].includes(hash)) throw new Error(`unsupported pbkdf2 hash "${hash}"`);
  return crypto.pbkdf2Sync(pw, salt, iterations, keylen, hash);
}

// ---------------------------------------------------------------------------
// Authenticated encryption — AES-256-GCM
// ---------------------------------------------------------------------------

const IV_BYTES = 12; // 96-bit nonce, the standard for GCM

/**
 * Encrypt a plaintext buffer/string with AES-256-GCM.
 * A fresh random IV is generated every call — never reuse an IV with a key.
 * `aad` (additional authenticated data) is authenticated but not encrypted; we
 * use it to bind each ciphertext to its slot (e.g. an item id) so ciphertexts
 * cannot be swapped between slots undetected.
 *
 * @param {Buffer} key - 32-byte key
 * @param {Buffer|string} plaintext
 * @param {Buffer|string} [aad]
 * @returns {{iv: Buffer, ct: Buffer, tag: Buffer}}
 */
export function encrypt(key, plaintext, aad) {
  assertKey(key);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad != null) cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([
    cipher.update(Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, 'utf8')),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return { iv, ct, tag };
}

/**
 * Decrypt an AES-256-GCM payload. Throws if the key is wrong or the data (or
 * its AAD) has been tampered with — GCM verifies the auth tag on `final()`.
 *
 * @param {Buffer} key - 32-byte key
 * @param {{iv: Buffer, ct: Buffer, tag: Buffer}} payload
 * @param {Buffer|string} [aad]
 * @returns {Buffer} plaintext
 */
export function decrypt(key, { iv, ct, tag }, aad) {
  assertKey(key);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  if (aad != null) decipher.setAAD(Buffer.from(aad));
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function assertKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('key must be a 32-byte Buffer');
  }
}

// ---------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------

/** Generate a fresh random 256-bit data-encryption key. */
export function generateDek() {
  return crypto.randomBytes(32);
}

/** Random salt for the KDF. */
export function generateSalt(bytes = 16) {
  return crypto.randomBytes(bytes);
}

export function randomBytes(n) {
  return crypto.randomBytes(n);
}

/** Unbiased integer in [0, max) using the platform CSPRNG. */
export function randomInt(max) {
  return crypto.randomInt(max);
}

/** Constant-time buffer comparison (avoids timing side channels). */
export function timingSafeEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
