// Tests for the crypto core, vault envelope, session model, and generator.
// Run with:  npm test   (i.e. node --test)

import { test } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

import * as crypto from '../src/crypto.js';
import { generatePassword, generatePassphrase, wordlistSize } from '../src/generator.js';

// Isolate all filesystem state in a temp dir BEFORE any vault/session call.
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-test-'));
process.env.PM_HOME = TMP;
// Keep the KDF cost but tests only derive a handful of times.

const vault = await import('../src/vault.js');
const session = await import('../src/session.js');

const MASTER = 'correct horse battery staple';

// --- crypto core -----------------------------------------------------------

test('AES-256-GCM round-trips', () => {
  const key = crypto.generateDek();
  const enc = crypto.encrypt(key, 'hello secret', 'aad-1');
  const out = crypto.decrypt(key, enc, 'aad-1').toString('utf8');
  assert.equal(out, 'hello secret');
});

test('wrong key fails to decrypt', () => {
  const enc = crypto.encrypt(crypto.generateDek(), 'data');
  assert.throws(() => crypto.decrypt(crypto.generateDek(), enc));
});

test('tampered ciphertext is rejected', () => {
  const key = crypto.generateDek();
  const enc = crypto.encrypt(key, 'important');
  enc.ct[0] ^= 0xff; // flip a byte
  assert.throws(() => crypto.decrypt(key, enc));
});

test('AAD mismatch is rejected (ciphertext cannot be moved between slots)', () => {
  const key = crypto.generateDek();
  const enc = crypto.encrypt(key, 'data', 'id-A');
  assert.throws(() => crypto.decrypt(key, enc, 'id-B'));
});

test('KDF rejects out-of-bounds / unsupported params (anti-DoS on untrusted vaults)', () => {
  const salt = crypto.generateSalt();
  assert.throws(() => crypto.deriveMasterKey('pw', salt, { algo: 'pbkdf2', iterations: 50, hash: 'sha256', keylen: 32 }), /out of allowed range/);
  assert.throws(() => crypto.deriveMasterKey('pw', salt, { algo: 'pbkdf2', iterations: 99999999999, hash: 'sha256', keylen: 32 }), /out of allowed range/);
  assert.throws(() => crypto.deriveMasterKey('pw', salt, { algo: 'pbkdf2', iterations: 650000, hash: 'md5', keylen: 32 }), /unsupported pbkdf2 hash/);
  assert.throws(() => crypto.deriveMasterKey('pw', salt, { algo: 'pbkdf2', iterations: 650000, hash: 'sha256', keylen: 64 }), /keylen/);
  assert.throws(() => crypto.deriveMasterKey('pw', salt, { algo: 'bogus', keylen: 32 }), /unsupported KDF algo/);
});

test('KDF is deterministic per salt and salt-sensitive', () => {
  const salt = crypto.generateSalt();
  const k1 = crypto.deriveMasterKey(MASTER, salt);
  const k2 = crypto.deriveMasterKey(MASTER, salt);
  assert.ok(k1.equals(k2));
  const k3 = crypto.deriveMasterKey(MASTER, crypto.generateSalt());
  assert.ok(!k1.equals(k3));
});

// --- vault envelope --------------------------------------------------------

test('create + unlock + item CRUD', () => {
  const { vault: v, dek } = vault.createVault(MASTER);
  assert.equal(v.items.length, 0);

  const item = vault.addItem(v, dek, {
    name: 'github',
    username: 'dj',
    password: 'p@ss',
    url: 'https://github.com',
  });
  assert.ok(item.id);

  // Re-load from disk and unlock with the master password.
  vault.saveVault(v);
  const fresh = vault.loadVault();
  const dek2 = vault.unlockWithPassword(MASTER, fresh);
  const items = vault.decryptItems(fresh, dek2);
  assert.equal(items.length, 1);
  assert.equal(items[0].password, 'p@ss');

  // find, update, remove
  const found = vault.findItems(fresh, dek2, 'github');
  assert.equal(found.length, 1);
  vault.updateItem(fresh, dek2, item.id, { password: 'new-pass', notes: null });
  const after = vault.decryptItems(fresh, dek2).find((i) => i.id === item.id);
  assert.equal(after.password, 'new-pass');
  assert.ok(vault.removeItem(fresh, item.id));
  assert.equal(fresh.items.length, 0);
});

test('wrong master password is rejected', () => {
  const { vault: v } = vault.createVault(MASTER);
  assert.throws(() => vault.unlockWithPassword('not the password', v), /invalid master password/);
});

test('the vault file leaks no plaintext secrets', () => {
  const { vault: v, dek } = vault.createVault(MASTER);
  vault.addItem(v, dek, { name: 'gmail', username: 'dj@x.com', password: 'SuperSecret123' });
  vault.saveVault(v);
  const raw = fs.readFileSync(path.join(TMP, 'vault.json'), 'utf8');
  assert.ok(!raw.includes('SuperSecret123'));
  assert.ok(!raw.includes('gmail'));
  assert.ok(!raw.includes('dj@x.com'));
});

test('change master password re-wraps without touching items', () => {
  const { vault: v, dek } = vault.createVault(MASTER);
  vault.addItem(v, dek, { name: 'site', password: 'keepme' });
  vault.saveVault(v);

  const fresh = vault.loadVault();
  vault.changeMasterPassword(fresh, MASTER, 'a brand new master');
  vault.saveVault(fresh);

  const reloaded = vault.loadVault();
  assert.throws(() => vault.unlockWithPassword(MASTER, reloaded), /invalid master password/);
  const dek2 = vault.unlockWithPassword('a brand new master', reloaded);
  assert.equal(vault.decryptItems(reloaded, dek2)[0].password, 'keepme');
});

// --- format v2: tombstones + lineage + migration ---------------------------

test('removeItem records a tombstone so deletes can sync', () => {
  const { vault: v, dek } = vault.createVault(MASTER);
  const item = vault.addItem(v, dek, { name: 'temp', password: 'x' });
  assert.ok(vault.removeItem(v, item.id));
  assert.ok(v.tombstones[item.id], 'a tombstone should be recorded');
  assert.equal(v.items.length, 0);
});

test('a new vault has a stable vaultId and keyUpdatedAt', () => {
  const { vault: v } = vault.createVault(MASTER);
  assert.match(v.vaultId, /[0-9a-f-]{36}/);
  assert.ok(v.keyUpdatedAt);
  assert.equal(v.version, 2);
});

test('changing the master password bumps keyUpdatedAt but keeps vaultId', () => {
  const { vault: v } = vault.createVault(MASTER);
  const id = v.vaultId;
  const before = v.keyUpdatedAt;
  vault.changeMasterPassword(v, MASTER, 'new master pw');
  assert.equal(v.vaultId, id, 'lineage id must survive a password change');
  assert.notEqual(v.keyUpdatedAt, before);
});

test('a legacy v1 vault (no vaultId/tombstones) loads and normalizes', () => {
  const { vault: v, dek } = vault.createVault(MASTER);
  vault.addItem(v, dek, { name: 'old', password: 'p' });
  // Downgrade to a v1-shaped file on disk.
  const legacy = { ...v, version: 1 };
  delete legacy.vaultId;
  delete legacy.keyUpdatedAt;
  delete legacy.tombstones;
  fs.writeFileSync(path.join(TMP, 'vault.json'), JSON.stringify(legacy));
  const loaded = vault.loadVault();
  assert.equal(loaded.version, 2);
  assert.deepEqual(loaded.tombstones, {});
  assert.ok(loaded.keyUpdatedAt);
  const dek2 = vault.unlockWithPassword(MASTER, loaded);
  assert.equal(vault.decryptItems(loaded, dek2)[0].password, 'p');
});

// --- session model ---------------------------------------------------------

test('unlock issues a token that recovers the DEK; wrong token fails', () => {
  const { dek } = vault.createVault(MASTER);
  const token = session.unlock(dek, 900);
  const recovered = session.resolveDek(token);
  assert.ok(recovered.equals(dek));

  // A wrong token of the correct length must be rejected by GCM.
  const badToken = crypto.randomBytes(32).toString('base64');
  assert.throws(() => session.resolveDek(badToken));
  session.lock();
  assert.throws(() => session.resolveDek(token), /locked/);
});

test('expired session is rejected and cleared', () => {
  const { dek } = vault.createVault(MASTER);
  const token = session.unlock(dek, -1); // already expired
  assert.throws(() => session.resolveDek(token), /expired/);
  assert.equal(session.sessionStatus().unlocked, false);
});

test('editing the session expiry to extend it is detected (expiry is AEAD-bound)', () => {
  const { dek } = vault.createVault(MASTER);
  const token = session.unlock(dek, 900);
  const p = path.join(TMP, 'session.json');
  const sess = JSON.parse(fs.readFileSync(p, 'utf8'));
  sess.expiresAt += 100 * 365 * 24 * 3600 * 1000; // try to extend ~100 years
  fs.writeFileSync(p, JSON.stringify(sess));
  assert.throws(() => session.resolveDek(token), /invalid session token/);
  session.lock();
});

// --- generator -------------------------------------------------------------

test('password generator honors length and charset', () => {
  const { password, entropyBits } = generatePassword({ length: 24, symbols: false });
  assert.equal(password.length, 24);
  assert.ok(!/[!@#$%^&*]/.test(password));
  assert.ok(entropyBits > 100);
});

test('excluding ambiguous chars works', () => {
  const { password } = generatePassword({ length: 40, excludeAmbiguous: true });
  assert.ok(!/[O0oIl1]/.test(password));
});

test('passphrase generator honors word count and reports entropy', () => {
  const { password, entropyBits } = generatePassphrase({ words: 5, separator: '-' });
  assert.equal(password.split('-').length, 5);
  assert.ok(wordlistSize > 200);
  assert.ok(entropyBits > 30);
});
