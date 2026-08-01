// session.js — the unlock model.
//
// `pm unlock` derives the master key from your master password, unwraps the DEK,
// then hands you back a random *session token* (printed once). The DEK is
// re-wrapped under that token and stored in session.json with an expiry. Later
// commands read the token from $PM_SESSION (or --session) to recover the DEK —
// they never see, store, or need the master password.
//
// Threat model for this file: session.json alone is useless (the DEK inside is
// encrypted). An attacker needs BOTH session.json AND the live token to read
// the vault, and only until the token expires or you run `pm lock`. This mirrors
// how `bw unlock` / BW_SESSION works — and is exactly what lets an agent fetch a
// credential during a task without ever handling the master password.

import fs from 'node:fs';
import { encrypt, decrypt, randomBytes } from './crypto.js';
import {
  sessionPath,
  sessionTtl,
  writeFileAtomic,
  b64,
  unb64,
  encPayloadToJson,
  encPayloadFromJson,
} from './util.js';

const VERSION = 1;
const SESSION_AAD = 'pm:session-dek:v1';

/**
 * Open a session for an unwrapped DEK. Returns the base64 session token to hand
 * to the caller (put it in $PM_SESSION). The DEK is stored only in encrypted
 * form, keyed by this token.
 */
export function unlock(dek, ttlSeconds = sessionTtl()) {
  const token = randomBytes(32);
  const expiresAt = Date.now() + ttlSeconds * 1000;
  // Bind the expiry into the AEAD's AAD: editing expiresAt in session.json (to
  // extend a captured session past its TTL) breaks the auth tag, so the DEK no
  // longer decrypts. The expiry is now tamper-evident, not just a plaintext hint.
  const wrapped = encrypt(token, dek, `${SESSION_AAD}|${expiresAt}`);
  writeFileAtomic(
    sessionPath(),
    JSON.stringify({
      version: VERSION,
      expiresAt,
      ttlSeconds,
      wrappedDek: encPayloadToJson(wrapped),
    })
  );
  return b64(token);
}

/**
 * Recover the DEK from an active session using the token. Throws with a clear
 * message if there is no session, it has expired, or the token is wrong.
 */
export function resolveDek(tokenB64) {
  if (!tokenB64) throw new Error('vault is locked — run "pm unlock" and set $PM_SESSION');
  const p = sessionPath();
  if (!fs.existsSync(p)) throw new Error('vault is locked — run "pm unlock" first');

  let sess;
  try {
    sess = JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    throw new Error('session file is corrupted — run "pm unlock" again');
  }
  if (Date.now() > sess.expiresAt) {
    lock();
    throw new Error('session expired — run "pm unlock" again');
  }

  const token = unb64(tokenB64);
  if (token.length !== 32) throw new Error('invalid session token');
  try {
    // AAD binds the exact expiresAt on disk — a tampered expiry fails here.
    return decrypt(token, encPayloadFromJson(sess.wrappedDek), `${SESSION_AAD}|${sess.expiresAt}`);
  } catch {
    throw new Error('invalid session token for the current session');
  }
}

/** End the session (delete session.json). Safe to call when already locked. */
export function lock() {
  const p = sessionPath();
  try {
    if (fs.existsSync(p)) fs.rmSync(p);
    return true;
  } catch {
    return false;
  }
}

/** Report whether a session exists and when it expires — without the token. */
export function sessionStatus() {
  const p = sessionPath();
  if (!fs.existsSync(p)) return { unlocked: false };
  try {
    const sess = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (Date.now() > sess.expiresAt) return { unlocked: false, expired: true };
    return { unlocked: true, expiresAt: sess.expiresAt };
  } catch {
    return { unlocked: false, corrupted: true };
  }
}
