// vault.js — the on-disk encrypted vault: envelope key management + item CRUD.
//
// File shape (all binary fields base64):
//   {
//     version, createdAt, updatedAt,
//     kdf:        { algo, N, r, p, keylen, salt },      // how the master key is derived
//     wrappedKey: { iv, ct, tag },                      // DEK encrypted by the master key
//     items: [ { id, createdAt, updatedAt, enc:{iv,ct,tag} } ]  // enc = payload encrypted by DEK
//   }
//
// The DEK (data-encryption key) is a random 256-bit key generated once at
// `init`. The master password only ever wraps/unwraps the DEK — so changing it
// re-wraps one key instead of re-encrypting the whole vault. Every item's
// payload (name, username, password, url, notes, totp) is encrypted; the file
// leaks only item ids and timestamps.

import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  KDF_DEFAULTS,
  deriveMasterKey,
  encrypt,
  decrypt,
  generateDek,
  generateSalt,
} from './crypto.js';
import {
  vaultPath,
  writeFileAtomic,
  b64,
  unb64,
  encPayloadToJson,
  encPayloadFromJson,
} from './util.js';

const VERSION = 2; // v2 adds vaultId (sync lineage), keyUpdatedAt, tombstones
const WRAP_AAD = 'pm:wrapped-dek:v1';

export function vaultExists() {
  return fs.existsSync(vaultPath());
}

// Bring any older/loaded vault object up to the current shape in memory.
// Safe to call repeatedly; only fills in missing fields.
export function normalizeVault(raw) {
  if (!raw.tombstones || typeof raw.tombstones !== 'object') raw.tombstones = {};
  if (!raw.keyUpdatedAt) raw.keyUpdatedAt = raw.createdAt || new Date().toISOString();
  // A v1 vault predates sync lineage; it gets an id the first time it's saved.
  raw.version = VERSION;
  return raw;
}

// --- persistence -----------------------------------------------------------

export function loadVault() {
  const p = vaultPath();
  if (!fs.existsSync(p)) throw new Error(`no vault at ${p} — run "pm init" first`);
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    throw new Error(`vault at ${p} is not valid JSON (corrupted?)`);
  }
  if (raw.version !== 1 && raw.version !== 2)
    throw new Error(`unsupported vault version ${raw.version}`);
  return normalizeVault(raw);
}

export function saveVault(vault) {
  // Any vault that gets saved gains a stable lineage id (needed for sync).
  if (!vault.vaultId) vault.vaultId = crypto.randomUUID();
  if (!vault.tombstones) vault.tombstones = {};
  vault.version = VERSION;
  vault.updatedAt = new Date().toISOString();
  writeFileAtomic(vaultPath(), JSON.stringify(vault, null, 2));
}

// --- creation & keys -------------------------------------------------------

/** Build and persist a brand-new empty vault. Returns { vault, dek }. */
export function createVault(masterPassword) {
  const salt = generateSalt(16);
  const kdf = { ...KDF_DEFAULTS, salt: b64(salt) };
  const masterKey = deriveMasterKey(masterPassword, salt, kdf);
  const dek = generateDek();
  const wrapped = encrypt(masterKey, dek, WRAP_AAD);
  const now = new Date().toISOString();
  const vault = {
    version: VERSION,
    vaultId: crypto.randomUUID(), // stable lineage id, survives password changes
    createdAt: now,
    updatedAt: now,
    keyUpdatedAt: now, // bumped on password change; merge keeps the newest key material
    kdf,
    wrappedKey: encPayloadToJson(wrapped),
    items: [],
    tombstones: {}, // id -> deletion time, so deletes propagate on sync
  };
  masterKey.fill(0);
  saveVault(vault);
  return { vault, dek };
}

/**
 * Verify the master password against the vault and return the unwrapped DEK.
 * Throws "invalid master password" if it doesn't match (GCM auth failure).
 */
export function unlockWithPassword(masterPassword, vault) {
  const salt = unb64(vault.kdf.salt);
  const masterKey = deriveMasterKey(masterPassword, salt, vault.kdf);
  try {
    const dek = decrypt(masterKey, encPayloadFromJson(vault.wrappedKey), WRAP_AAD);
    return dek;
  } catch {
    throw new Error('invalid master password');
  } finally {
    masterKey.fill(0);
  }
}

/** Re-wrap the DEK under a new master password (fresh salt). Returns the vault. */
export function changeMasterPassword(vault, oldPassword, newPassword) {
  const dek = unlockWithPassword(oldPassword, vault); // verifies old password
  const salt = generateSalt(16);
  const kdf = { ...KDF_DEFAULTS, salt: b64(salt) };
  const masterKey = deriveMasterKey(newPassword, salt, kdf);
  const wrapped = encrypt(masterKey, dek, WRAP_AAD);
  masterKey.fill(0);
  dek.fill(0);
  vault.kdf = kdf;
  vault.wrappedKey = encPayloadToJson(wrapped);
  vault.keyUpdatedAt = new Date().toISOString(); // so peers adopt the new key material
  return vault;
}

// --- items -----------------------------------------------------------------

const FIELDS = ['name', 'username', 'password', 'url', 'notes', 'totp'];

function encryptPayload(dek, id, payload) {
  const clean = {};
  for (const f of FIELDS) if (payload[f] != null && payload[f] !== '') clean[f] = String(payload[f]);
  return encPayloadToJson(encrypt(dek, JSON.stringify(clean), id));
}

function decryptPayload(dek, item) {
  const plain = decrypt(dek, encPayloadFromJson(item.enc), item.id);
  return JSON.parse(plain.toString('utf8'));
}

/** Return all items with their payloads decrypted. */
export function decryptItems(vault, dek) {
  return vault.items.map((item) => ({
    id: item.id,
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
    ...decryptPayload(dek, item),
  }));
}

/** Add a new item. `payload` must include at least `name`. Returns the item. */
export function addItem(vault, dek, payload) {
  if (!payload.name) throw new Error('an item name is required');
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  vault.items.push({ id, createdAt: now, updatedAt: now, enc: encryptPayload(dek, id, payload) });
  return { id, createdAt: now, updatedAt: now, ...payload };
}

/** Patch an existing item by id. Returns the updated decrypted item. */
export function updateItem(vault, dek, id, patch) {
  const item = vault.items.find((i) => i.id === id);
  if (!item) throw new Error(`no item with id ${id}`);
  const current = decryptPayload(dek, item);
  const merged = { ...current };
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) delete merged[k]; // explicit null clears a field
    else merged[k] = v;
  }
  item.enc = encryptPayload(dek, id, merged);
  item.updatedAt = new Date().toISOString();
  return { id, createdAt: item.createdAt, updatedAt: item.updatedAt, ...merged };
}

/** Remove an item by id, recording a tombstone so the delete syncs to peers. */
export function removeItem(vault, id) {
  const before = vault.items.length;
  vault.items = vault.items.filter((i) => i.id !== id);
  const removed = vault.items.length < before;
  if (removed) {
    if (!vault.tombstones) vault.tombstones = {};
    vault.tombstones[id] = new Date().toISOString();
  }
  return removed;
}

/**
 * Find items matching a query (case-insensitive). An exact name match wins and
 * is returned alone; otherwise all substring matches on name/url/username are
 * returned, sorted by name.
 */
export function findItems(vault, dek, query) {
  const q = query.toLowerCase();
  const all = decryptItems(vault, dek);
  const exact = all.filter((i) => (i.name || '').toLowerCase() === q);
  if (exact.length) return exact;
  return all
    .filter((i) =>
      [i.name, i.url, i.username].some((v) => v && v.toLowerCase().includes(q))
    )
    .sort((a, b) => (a.name || '').localeCompare(b.name || ''));
}

export { FIELDS };
