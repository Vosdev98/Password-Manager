// extension/lib/vault.js — vault format operations for the browser, matching
// the desktop format exactly (see ../../src/vault.js). Storage is
// chrome.storage.local; the DEK is never persisted here (see background.js).

import {
  deriveMasterKey,
  encrypt,
  decrypt,
  randomBytes,
  strToU8,
  u8ToStr,
  u8ToB64,
  b64ToU8,
  encPayloadToJson,
  encPayloadFromJson,
} from './crypto.js';

export const VERSION = 2; // v2 adds vaultId (sync lineage), keyUpdatedAt, tombstones
const WRAP_AAD = 'pm:wrapped-dek:v1';
export const KDF_DEFAULTS = { algo: 'pbkdf2', iterations: 650000, hash: 'sha256', keylen: 32 };
const FIELDS = ['name', 'username', 'password', 'url', 'notes', 'totp'];
const STORAGE_KEY = 'pm_vault';

export function normalizeVault(raw) {
  if (!raw.tombstones || typeof raw.tombstones !== 'object') raw.tombstones = {};
  if (!raw.keyUpdatedAt) raw.keyUpdatedAt = raw.createdAt || new Date().toISOString();
  raw.version = VERSION;
  return raw;
}

// --- persistence (chrome.storage.local) ------------------------------------
export async function loadVault() {
  const got = await chrome.storage.local.get(STORAGE_KEY);
  const v = got[STORAGE_KEY] || null;
  return v ? normalizeVault(v) : null;
}
export async function saveVault(vault) {
  if (!vault.vaultId) vault.vaultId = crypto.randomUUID();
  if (!vault.tombstones) vault.tombstones = {};
  vault.version = VERSION;
  vault.updatedAt = new Date().toISOString();
  await chrome.storage.local.set({ [STORAGE_KEY]: vault });
}
export async function hasVault() {
  return (await loadVault()) != null;
}

// --- creation & keys -------------------------------------------------------
export async function createVault(masterPassword) {
  const salt = randomBytes(16);
  const kdf = { ...KDF_DEFAULTS, salt: u8ToB64(salt) };
  const masterKey = await deriveMasterKey(masterPassword, salt, kdf);
  const dek = randomBytes(32);
  const wrapped = await encrypt(masterKey, dek, WRAP_AAD);
  const now = new Date().toISOString();
  const vault = {
    version: VERSION,
    vaultId: crypto.randomUUID(),
    createdAt: now,
    updatedAt: now,
    keyUpdatedAt: now,
    kdf,
    wrappedKey: encPayloadToJson(wrapped),
    items: [],
    tombstones: {},
  };
  await saveVault(vault);
  return { vault, dek };
}

/** Verify the master password and return the unwrapped DEK (Uint8Array). */
export async function unlockWithPassword(masterPassword, vault) {
  const salt = b64ToU8(vault.kdf.salt);
  const masterKey = await deriveMasterKey(masterPassword, salt, vault.kdf);
  try {
    return await decrypt(masterKey, encPayloadFromJson(vault.wrappedKey), WRAP_AAD);
  } catch {
    throw new Error('invalid master password');
  }
}

export async function changeMasterPassword(vault, oldPassword, newPassword) {
  const dek = await unlockWithPassword(oldPassword, vault);
  const salt = randomBytes(16);
  const kdf = { ...KDF_DEFAULTS, salt: u8ToB64(salt) };
  const masterKey = await deriveMasterKey(newPassword, salt, kdf);
  const wrapped = await encrypt(masterKey, dek, WRAP_AAD);
  vault.kdf = kdf;
  vault.wrappedKey = encPayloadToJson(wrapped);
  vault.keyUpdatedAt = new Date().toISOString();
  return vault;
}

// --- items -----------------------------------------------------------------
async function encryptPayload(dek, id, payload) {
  const clean = {};
  for (const f of FIELDS) if (payload[f] != null && payload[f] !== '') clean[f] = String(payload[f]);
  const out = await encrypt(dek, strToU8(JSON.stringify(clean)), id);
  return encPayloadToJson(out);
}
async function decryptPayload(dek, item) {
  const plain = await decrypt(dek, encPayloadFromJson(item.enc), item.id);
  return JSON.parse(u8ToStr(plain));
}

export async function decryptItems(vault, dek) {
  const out = [];
  for (const item of vault.items) {
    out.push({
      id: item.id,
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      ...(await decryptPayload(dek, item)),
    });
  }
  return out;
}

export async function addItem(vault, dek, payload) {
  if (!payload.name) throw new Error('an item name is required');
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  vault.items.push({ id, createdAt: now, updatedAt: now, enc: await encryptPayload(dek, id, payload) });
  return { id, createdAt: now, updatedAt: now, ...payload };
}

export async function updateItem(vault, dek, id, patch) {
  const item = vault.items.find((i) => i.id === id);
  if (!item) throw new Error(`no item with id ${id}`);
  const current = await decryptPayload(dek, item);
  const merged = { ...current };
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) delete merged[k];
    else merged[k] = v;
  }
  item.enc = await encryptPayload(dek, id, merged);
  item.updatedAt = new Date().toISOString();
  return { id, createdAt: item.createdAt, updatedAt: item.updatedAt, ...merged };
}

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

// Common multi-tenant suffixes where a subdomain is a DIFFERENT owner. A stored
// bare suffix here must NOT be widened to match arbitrary subdomains (e.g.
// "github.io" must not fill on "attacker.github.io"). Not a full Public Suffix
// List, but it covers the practical shared-hosting risks.
const PUBLIC_SUFFIXES = new Set([
  'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app',
  'firebaseapp.com', 'herokuapp.com', 'appspot.com', 'azurewebsites.net',
  'cloudfront.net', 'amazonaws.com', 's3.amazonaws.com', 'glitch.me', 'repl.co',
  'surge.sh', 'now.sh', 'onrender.com', 'fly.dev', 'workers.dev', 'r2.dev',
  'co.uk', 'com.au', 'co.jp', 'co.nz', 'com.br',
]);

function hostname(u) {
  try {
    return new URL(u.includes('://') ? u : 'https://' + u).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return (u || '').toLowerCase().replace(/^www\./, '');
  }
}

/**
 * Origin-aware match for autofill. Fills only on the exact host, or on a
 * subdomain of the STORED host when that stored host is a real registrable
 * domain (never a shared public suffix). Does NOT fill a subdomain credential on
 * its parent domain. Lookalikes (evil-github.com, github.com.evil.com) never match.
 */
export function matchHost(items, host) {
  const h = (host || '').toLowerCase().replace(/^www\./, '');
  if (!h) return [];
  return items.filter((i) => {
    if (!i.url) return false;
    const ih = hostname(i.url);
    if (!ih) return false;
    if (ih === h) return true;
    if (h.endsWith('.' + ih) && !PUBLIC_SUFFIXES.has(ih)) return true; // page is a subdomain of stored host
    return false;
  });
}

export { FIELDS };
