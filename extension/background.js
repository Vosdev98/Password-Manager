// background.js — the extension's service worker.
//
// Session model (mirrors the desktop app): after `unlock`, the DEK is held in
// chrome.storage.session, which is IN-MEMORY only — never written to disk and
// cleared when the browser closes. An alarm auto-locks after inactivity. The
// master password is used once to unwrap the DEK and is never stored.

import {
  loadVault,
  saveVault,
  hasVault,
  createVault,
  unlockWithPassword,
  changeMasterPassword,
  decryptItems,
  addItem,
  updateItem,
  removeItem,
  matchHost,
} from './lib/vault.js';
import { u8ToB64, b64ToU8 } from './lib/crypto.js';
import { generatePassword, estimateBits } from './lib/generator.js';

const SESSION = 'pm_session'; // { dek: b64, expiresAt } in storage.session
const PENDING = 'pm_pending'; // captured login awaiting a save decision
const DEFAULT_TTL_MIN = 15;

// --- session (DEK) ---------------------------------------------------------
async function getDek() {
  const got = await chrome.storage.session.get(SESSION);
  const s = got[SESSION];
  if (!s) return null;
  if (Date.now() > s.expiresAt) {
    await lock();
    return null;
  }
  // sliding expiry: extend on use
  s.expiresAt = Date.now() + DEFAULT_TTL_MIN * 60000;
  await chrome.storage.session.set({ [SESSION]: s });
  return b64ToU8(s.dek);
}

async function setDek(dekU8, ttlMin = DEFAULT_TTL_MIN) {
  await chrome.storage.session.set({
    [SESSION]: { dek: u8ToB64(dekU8), expiresAt: Date.now() + ttlMin * 60000 },
  });
  chrome.alarms.create('autolock', { periodInMinutes: 1 });
}

async function lock() {
  await chrome.storage.session.remove(SESSION);
  chrome.action.setBadgeText({ text: '' });
}

chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === 'autolock') {
    const got = await chrome.storage.session.get(SESSION);
    if (!got[SESSION]) return;
    if (Date.now() > got[SESSION].expiresAt) await lock();
    else await quietSync(); // pick up passwords just made in the desktop app
  }
});

// --- desktop sync ----------------------------------------------------------
// Everything that rewrites the stored vault runs one at a time. Without this, a
// login saved while a sync is in flight would be overwritten by its reply.
let queue = Promise.resolve();
function serial(fn) {
  const run = queue.then(fn);
  queue = run.catch(() => {});
  return run;
}
const WRITES = new Set([
  'initVault', 'changePassword', 'add', 'update', 'delete', 'importVault',
  'confirmPending', 'connectDesktop', 'syncNow',
]);
const SYNC_AFTER = new Set(['unlock', 'add', 'update', 'delete', 'confirmPending']);

async function syncConfig() {
  const got = await chrome.storage.local.get('pm_sync');
  return got.pm_sync || {};
}

async function hubFetch(c, init = {}) {
  let res;
  try {
    res = await fetch(c.url + '/vault', {
      ...init,
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + c.token },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    throw new Error('cannot reach the desktop app. Open Vault PM and try again');
  }
  if (res.status === 401) throw new Error('the desktop app refused this code. Copy a new one from Connect browser');
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || 'sync failed: HTTP ' + res.status);
  }
  return res.json();
}

async function syncNow() {
  const c = await syncConfig();
  if (!c.url || !c.token) throw new Error('connect to the desktop app first');
  const local = await loadVault();
  if (!local) throw new Error('no vault to sync');
  const merged = await hubFetch(c, { method: 'POST', body: JSON.stringify(local) });
  // Never overwrite our vault with a foreign lineage.
  if (merged.vaultId !== local.vaultId) throw new Error('server returned a different vault lineage');
  // Sync must never change how THIS device unlocks — keep our key material.
  merged.kdf = local.kdf;
  merged.wrappedKey = local.wrappedKey;
  merged.keyUpdatedAt = local.keyUpdatedAt;
  await chrome.storage.local.set({ pm_vault: merged });
  return { itemsAfter: (merged.items || []).length };
}

// Best effort: the desktop app being closed must never get in the way.
async function quietSync() {
  const c = await syncConfig();
  if (!c.url || !c.token) return false;
  return serial(syncNow).then(() => true, () => false);
}

// Connecting makes this browser use the desktop vault. A browser vault created
// separately has a different encryption key, so the two cannot be merged.
// Return true to replace the browser's vault, or throw to stop.
// Logins are never discarded: a browser vault that holds any is left alone.
function mayReplaceBrowserVault(existing, desktop) {
  if (!existing || existing.vaultId === desktop.vaultId) return true;
  if (!existing.items.length) return true;
  throw new Error(
    `this browser has its own vault with ${existing.items.length} login(s). Nothing was changed; add them to the desktop app and delete them here first`
  );
}

async function connectDesktop(code) {
  const m = /^(https?:\/\/[^\s#/]+)\/?#(\S+)$/.exec(String(code || '').trim());
  if (!m) throw new Error('that is not a connection code. Copy it from Connect browser in the desktop app');
  const c = { url: m[1], token: m[2] };
  const desktop = await hubFetch(c);
  if (!desktop.vaultId || !desktop.wrappedKey || !desktop.kdf) throw new Error('the desktop app sent an invalid vault');
  const existing = await loadVault();
  const same = existing && existing.vaultId === desktop.vaultId;
  if (!same && mayReplaceBrowserVault(existing, desktop)) {
    await chrome.storage.local.set({ pm_vault: desktop });
    await lock(); // the old key does not open this vault
  }
  await chrome.storage.local.set({ pm_sync: c });
  if (same) {
    // Reconnecting by hand is how a changed master password reaches this browser.
    Object.assign(existing, { kdf: desktop.kdf, wrappedKey: desktop.wrappedKey, keyUpdatedAt: desktop.keyUpdatedAt });
    await saveVault(existing);
    await syncNow();
  }
  return { connected: true };
}

// --- message dispatch ------------------------------------------------------
// Only these message types may come from a content script (which runs on every
// page). Everything else (unlock, list, export/import, sync, …) is reachable
// only from the extension's own pages (the popup), so a compromised page can't
// drive the vault even if it reaches the service worker.
const CONTENT_ALLOWED = new Set(['pageMatches', 'revealFill', 'capture']);

function hostOf(sender) {
  try {
    return new URL(sender.origin || sender.tab.url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (WRITES.has(msg.type) ? serial(() => handle(msg, sender)) : handle(msg, sender))
    .then((data) => {
      sendResponse({ ok: true, data });
      if (SYNC_AFTER.has(msg.type)) quietSync();
    })
    .catch((e) => sendResponse({ ok: false, error: e.message || String(e) }));
  return true; // keep the channel open for the async response
});

async function handle(msg, sender) {
  // A content script has sender.tab set; a popup/extension page does not.
  const fromTab = !!(sender && sender.tab);
  if (fromTab && !CONTENT_ALLOWED.has(msg.type)) throw new Error('forbidden');
  // Trust the sender's real origin over any host value in the message body.
  const senderHost = fromTab ? hostOf(sender) : null;

  switch (msg.type) {
    case 'status': {
      const dek = await getDek();
      const vault = await loadVault();
      return {
        hasVault: vault != null,
        unlocked: dek != null,
        count: vault ? vault.items.length : 0,
      };
    }

    case 'initVault': {
      if (await hasVault()) throw new Error('a vault already exists in this browser');
      const { dek } = await createVault(msg.password);
      await setDek(dek);
      return { created: true };
    }

    case 'unlock': {
      const vault = await loadVault();
      if (!vault) throw new Error('no vault yet — create one first');
      const dek = await unlockWithPassword(msg.password, vault);
      await setDek(dek);
      return { unlocked: true };
    }

    case 'lock':
      await lock();
      return { locked: true };

    case 'changePassword': {
      const vault = await loadVault();
      const v = await changeMasterPassword(vault, msg.oldPassword, msg.newPassword);
      await saveVault(v);
      await lock();
      return { changed: true };
    }

    case 'list': {
      const { vault, dek } = await requireUnlocked();
      const items = (await decryptItems(vault, dek))
        .map(({ password, totp, notes, ...rest }) => rest)
        .sort((a, b) => (a.name || '').localeCompare(b.name || ''));
      return { items };
    }

    case 'get': {
      const { vault, dek } = await requireUnlocked();
      const item = (await decryptItems(vault, dek)).find((i) => i.id === msg.id);
      if (!item) throw new Error('not found');
      return { item };
    }

    case 'add': {
      const { vault, dek } = await requireUnlocked();
      const item = await addItem(vault, dek, msg.payload);
      await saveVault(vault);
      return { item };
    }

    case 'update': {
      const { vault, dek } = await requireUnlocked();
      const item = await updateItem(vault, dek, msg.id, msg.patch);
      await saveVault(vault);
      return { item };
    }

    case 'delete': {
      const { vault } = await requireUnlocked();
      const ok = removeItem(vault, msg.id);
      await saveVault(vault);
      return { ok };
    }

    case 'audit': {
      const { vault, dek } = await requireUnlocked();
      const items = (await decryptItems(vault, dek)).filter((i) => i.password);
      const seen = new Map();
      for (const i of items) {
        if (!seen.has(i.password)) seen.set(i.password, []);
        seen.get(i.password).push(i.name);
      }
      const reused = [...seen.values()].filter((n) => n.length > 1);
      const weak = items
        .map((i) => ({ name: i.name, bits: estimateBits(i.password) }))
        .filter((i) => i.bits < 60)
        .sort((a, b) => a.bits - b.bits);
      return { total: items.length, reused, weak };
    }

    case 'generate':
      return generatePassword(msg.opts || {});

    case 'exportVault':
      return { vault: await loadVault() };

    case 'importVault': {
      // Used by sync / migration. Replaces the local vault with the given one.
      if (!msg.vault || msg.vault.version == null) throw new Error('invalid vault');
      await saveVault(msg.vault);
      await lock();
      return { imported: true };
    }

    // ---- content-script (autofill) endpoints ----
    case 'pageMatches': {
      const host = senderHost || msg.host; // prefer the verified sender origin
      const dek = await getDek();
      if (!dek) return { unlocked: false, matches: [] };
      const vault = await loadVault();
      const all = await decryptItems(vault, dek);
      const matches = matchHost(all, host).map(({ id, name, username }) => ({ id, name, username }));
      return { unlocked: true, matches };
    }

    case 'revealFill': {
      const { vault, dek } = await requireUnlocked();
      const item = (await decryptItems(vault, dek)).find((i) => i.id === msg.id);
      if (!item) throw new Error('not found');
      // If the request came from a page, that page's real origin MUST match the
      // item — so a script on evil.com can't ask for a github.com credential.
      if (senderHost && matchHost([item], senderHost).length === 0)
        throw new Error('host mismatch');
      return { username: item.username || '', password: item.password || '' };
    }

    case 'capture': {
      // A submitted login. Only handle it while unlocked, so we never store a
      // captured plaintext password in memory when the vault is locked.
      const dek = await getDek();
      if (!dek) return { known: false };
      const host = senderHost || msg.host;
      const vault = await loadVault();
      const all = await decryptItems(vault, dek);
      const known = matchHost(all, host).some(
        (i) => i.username === msg.username && i.password === msg.password
      );
      if (!known && msg.password) {
        await chrome.storage.session.set({
          [PENDING]: { host, url: msg.url, username: msg.username, password: msg.password },
        });
        chrome.action.setBadgeText({ text: 'save' });
        chrome.action.setBadgeBackgroundColor({ color: '#5b8def' });
      }
      return { known };
    }

    case 'getPending': {
      const got = await chrome.storage.session.get(PENDING);
      return { pending: got[PENDING] || null };
    }

    case 'confirmPending': {
      const got = await chrome.storage.session.get(PENDING);
      const p = got[PENDING];
      if (!p) throw new Error('nothing to save');
      const { vault, dek } = await requireUnlocked();
      if (msg.id) await updateItem(vault, dek, msg.id, { password: p.password, username: p.username });
      else
        await addItem(vault, dek, {
          name: msg.name || p.host,
          username: p.username,
          password: p.password,
          url: p.url,
        });
      await saveVault(vault);
      await chrome.storage.session.remove(PENDING);
      chrome.action.setBadgeText({ text: '' });
      return { saved: true };
    }

    case 'dismissPending':
      await chrome.storage.session.remove(PENDING);
      chrome.action.setBadgeText({ text: '' });
      return { dismissed: true };

    // ---- popup -> active tab autofill ----
    case 'fillActiveTab': {
      const { vault, dek } = await requireUnlocked();
      const item = (await decryptItems(vault, dek)).find((i) => i.id === msg.id);
      if (!item) throw new Error('not found');
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab) throw new Error('no active tab');
      await chrome.tabs.sendMessage(tab.id, {
        type: 'fill',
        username: item.username || '',
        password: item.password || '',
      });
      return { filled: true };
    }

    // ---- sync with the desktop app (or a hub over Tailscale) ----
    case 'connectDesktop':
      return connectDesktop(msg.code);

    case 'syncStatus': {
      const c = await syncConfig();
      return { connected: !!(c.url && c.token) };
    }

    case 'syncNow':
      return syncNow();

    case 'syncQuiet':
      return { synced: await quietSync() };

    default:
      throw new Error('unknown message: ' + msg.type);
  }
}

async function requireUnlocked() {
  const dek = await getDek();
  if (!dek) throw new Error('locked');
  const vault = await loadVault();
  if (!vault) throw new Error('no vault');
  return { vault, dek };
}
