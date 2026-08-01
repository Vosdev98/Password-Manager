// extension/lib/crypto.js — WebCrypto implementation of the SAME vault crypto
// used by the desktop app, so one encrypted vault is byte-for-byte compatible
// across Windows, Chrome, and (later) iOS.
//
//   KDF:     PBKDF2-HMAC-SHA256  (available in WebCrypto; scrypt is not)
//   Cipher:  AES-256-GCM, 12-byte IV, 16-byte tag stored separately
//   Base64:  standard (matches Node's Buffer base64)
//
// WebCrypto's AES-GCM returns ciphertext WITH the 16-byte tag appended; we split
// it off so the on-disk shape {iv, ct, tag} matches what Node writes.

const IV_BYTES = 12;
const TAG_BYTES = 16;
const enc = new TextEncoder();

// --- base64 (standard, matches Node) ---------------------------------------
export function u8ToB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}
export function b64ToU8(b64) {
  const s = atob(b64);
  const u8 = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i);
  return u8;
}
export const strToU8 = (s) => enc.encode(s);
export const u8ToStr = (u8) => new TextDecoder().decode(u8);

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

// --- KDF -------------------------------------------------------------------
const HASH_MAP = { sha256: 'SHA-256', sha512: 'SHA-512' };

export async function deriveMasterKey(password, saltU8, kdf) {
  if (kdf.algo && kdf.algo !== 'pbkdf2') {
    throw new Error(
      `this vault uses the "${kdf.algo}" KDF, which the browser cannot compute. ` +
      `Create the vault with PBKDF2 (the default) for cross-device use.`
    );
  }
  // Bound plaintext KDF params so an untrusted vault can't DoS unlock or
  // silently produce a non-AES-256 key.
  const keylen = kdf.keylen || 32;
  if (keylen !== 32) throw new Error('unsupported KDF keylen (must be 32)');
  const iterations = kdf.iterations;
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 10000000)
    throw new Error('pbkdf2 iterations out of allowed range');
  const hashName = HASH_MAP[kdf.hash];
  if (!hashName) throw new Error(`unsupported pbkdf2 hash "${kdf.hash}"`);

  const baseKey = await crypto.subtle.importKey('raw', strToU8(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltU8, iterations, hash: hashName },
    baseKey,
    keylen * 8
  );
  return new Uint8Array(bits);
}

// --- AES-256-GCM -----------------------------------------------------------
async function importAesKey(rawU8) {
  return crypto.subtle.importKey('raw', rawU8, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

/** Encrypt bytes; returns { iv, ct, tag } as Uint8Arrays (tag split off). */
export async function encrypt(rawKeyU8, plaintextU8, aadStr) {
  const key = await importAesKey(rawKeyU8);
  const iv = randomBytes(IV_BYTES);
  const params = { name: 'AES-GCM', iv };
  if (aadStr != null) params.additionalData = strToU8(aadStr);
  const out = new Uint8Array(await crypto.subtle.encrypt(params, key, plaintextU8));
  return {
    iv,
    ct: out.slice(0, out.length - TAG_BYTES),
    tag: out.slice(out.length - TAG_BYTES),
  };
}

/** Decrypt { iv, ct, tag }; throws on wrong key or tampering. */
export async function decrypt(rawKeyU8, { iv, ct, tag }, aadStr) {
  const key = await importAesKey(rawKeyU8);
  const params = { name: 'AES-GCM', iv };
  if (aadStr != null) params.additionalData = strToU8(aadStr);
  const ctTag = new Uint8Array(ct.length + tag.length);
  ctTag.set(ct, 0);
  ctTag.set(tag, ct.length);
  return new Uint8Array(await crypto.subtle.decrypt(params, key, ctTag));
}

// --- JSON payload <-> Uint8Array helpers -----------------------------------
export const encPayloadToJson = ({ iv, ct, tag }) => ({
  iv: u8ToB64(iv),
  ct: u8ToB64(ct),
  tag: u8ToB64(tag),
});
export const encPayloadFromJson = ({ iv, ct, tag }) => ({
  iv: b64ToU8(iv),
  ct: b64ToU8(ct),
  tag: b64ToU8(tag),
});
