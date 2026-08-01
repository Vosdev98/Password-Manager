// extension-vault.test.js — runs the extension's vault layer in Node by stubbing
// chrome.storage, then proves a DESKTOP-created vault opens through the extension
// code path (the exact cross-device sync scenario).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

// --- minimal chrome.storage stub (in-memory) -------------------------------
const store = {};
globalThis.chrome = {
  storage: {
    local: {
      get: async (k) => (typeof k === 'string' ? { [k]: store[k] } : {}),
      set: async (o) => void Object.assign(store, o),
      remove: async (k) => void delete store[k],
    },
    session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
  },
};

const V = await import('../extension/lib/vault.js'); // WebCrypto-based
const D = await import('../src/vault.js'); // node:crypto-based (desktop)

test('extension vault: create, unlock, CRUD, host match', async () => {
  const { vault, dek } = await V.createVault('master pw');
  await V.addItem(vault, dek, { name: 'github', username: 'dj', password: 'p@ss', url: 'https://github.com' });
  await V.saveVault(vault);

  const loaded = await V.loadVault();
  const dek2 = await V.unlockWithPassword('master pw', loaded);
  const items = await V.decryptItems(loaded, dek2);
  assert.equal(items.length, 1);
  assert.equal(items[0].password, 'p@ss');
  assert.equal(V.matchHost(items, 'github.com').length, 1);
  assert.equal(V.matchHost(items, 'example.com').length, 0);

  await assert.rejects(V.unlockWithPassword('wrong', loaded), /invalid master password/);
});

test('matchHost blocks lookalikes, shared-hosting, and parent-domain fills (M2)', () => {
  const gh = [{ url: 'https://github.com' }];
  assert.equal(V.matchHost(gh, 'github.com').length, 1, 'exact host matches');
  assert.equal(V.matchHost(gh, 'www.github.com').length, 1, 'www is normalized');
  assert.equal(V.matchHost(gh, 'login.github.com').length, 1, 'subdomain of stored host matches');
  assert.equal(V.matchHost(gh, 'evil-github.com').length, 0, 'hyphen lookalike does not match');
  assert.equal(V.matchHost(gh, 'github.com.evil.com').length, 0, 'suffix lookalike does not match');

  // Shared public-suffix hosting: a stored bare suffix must not fill on siblings.
  const pages = [{ url: 'https://github.io' }];
  assert.equal(V.matchHost(pages, 'attacker.github.io').length, 0, 'public-suffix widening blocked');

  // A subdomain credential must NOT be offered on its parent domain.
  const sub = [{ url: 'https://login.corp.example.com' }];
  assert.equal(V.matchHost(sub, 'example.com').length, 0, 'no parent-domain fill');
});

test('a DESKTOP-created vault unlocks and decrypts through the extension', async () => {
  process.env.PM_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-xdev-'));
  const { vault: dvault, dek: ddek } = D.createVault('shared master');
  D.addItem(dvault, ddek, { name: 'bank', username: 'dj', password: 'Str0ng-#pass', url: 'https://bank.example' });
  D.saveVault(dvault);

  // Hand the on-disk desktop vault JSON to the extension's storage.
  const onDisk = JSON.parse(fs.readFileSync(path.join(process.env.PM_HOME, 'vault.json'), 'utf8'));
  store.pm_vault = onDisk;

  const loaded = await V.loadVault();
  const dek = await V.unlockWithPassword('shared master', loaded);
  const items = await V.decryptItems(loaded, dek);
  assert.equal(items.find((i) => i.name === 'bank').password, 'Str0ng-#pass');
});
