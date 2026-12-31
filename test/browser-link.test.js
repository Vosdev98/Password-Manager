// browser-link.test.js — the extension's real service worker talking to the real
// desktop hub over loopback, with only the chrome.* APIs stubbed.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import net from 'node:net';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-link-'));
process.env.PM_HOME = home;
delete process.env.PM_VAULT;
delete process.env.PM_SYNC_TOKEN;
process.env.PM_SYNC_PORT = String(
  await new Promise((r) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => r(port));
    });
  })
);

const area = (o = {}) => ({
  o,
  get: async (k) => structuredClone(k in o ? { [k]: o[k] } : {}),
  set: async (v) => void Object.assign(o, structuredClone(v)),
  remove: async (k) => void delete o[k],
});
const local = area();
const session = area();
let onMessage;
let onAlarm;
globalThis.chrome = {
  storage: { local, session },
  alarms: { create() {}, onAlarm: { addListener: (f) => (onAlarm = f) } },
  action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
  runtime: { onMessage: { addListener: (f) => (onMessage = f) } },
};
const raw = (msg, sender = {}) => new Promise((r) => onMessage(msg, sender, r));
const ext = async (type, rest = {}) => {
  const r = await raw({ type, ...rest });
  if (!r.ok) throw new Error(r.error);
  return r.data;
};

const D = await import('../src/vault.js');
const { startBrowserLink } = await import('../src/sync-server.js');
await import('../extension/background.js');

const PW = 'throwaway master';
const { dek } = D.createVault(PW);
const desktopAdd = (payload) => {
  const v = D.loadVault();
  const it = D.addItem(v, dek, payload);
  D.saveVault(v);
  return it;
};
const desktopNames = () => D.decryptItems(D.loadVault(), dek).map((i) => i.name).sort();
let link = await startBrowserLink();
after(() => {
  link.server?.close();
  link.server?.closeAllConnections();
  fs.rmSync(home, { recursive: true, force: true });
});

test('rejects a bad code and a wrong token, leaving the browser untouched', async () => {
  await assert.rejects(ext('connectDesktop', { code: 'nonsense' }), /not a connection code/);
  await assert.rejects(ext('connectDesktop', { code: link.code + 'x' }), /refused this code/);
  assert.equal(local.o.pm_vault, undefined);
  assert.equal(local.o.pm_sync, undefined);
});

test('a web page cannot connect or sync', async () => {
  const tab = { tab: { url: 'https://evil.example/' }, origin: 'https://evil.example' };
  for (const type of ['connectDesktop', 'syncNow', 'syncQuiet', 'syncStatus'])
    assert.equal((await raw({ type, code: link.code }, tab)).error, 'forbidden');
});

test('a browser vault that holds logins is never replaced', async () => {
  await ext('initVault', { password: 'separate one' });
  await ext('add', { payload: { name: 'only here', password: 'x' } });
  const before = structuredClone(local.o.pm_vault);
  await assert.rejects(ext('connectDesktop', { code: link.code }), /own vault with 1 login/);
  assert.deepEqual(local.o.pm_vault, before);
  delete local.o.pm_vault;
  await ext('lock');
});

test('connect, unlock with the desktop password, and sync both ways', async () => {
  desktopAdd({ name: 'from desktop', username: 'dj', password: 'pw1', url: 'https://a.example' });
  await ext('connectDesktop', { code: link.code });
  await assert.rejects(ext('unlock', { password: 'wrong' }), /invalid master password/);
  await ext('unlock', { password: PW });
  assert.deepEqual((await ext('list')).items.map((i) => i.name), ['from desktop']);

  await ext('add', { payload: { name: 'from chrome', password: 'pw2' } });
  await ext('syncQuiet');
  assert.deepEqual(desktopNames(), ['from chrome', 'from desktop']);

  desktopAdd({ name: 'later', password: 'pw3' });
  await onAlarm({ name: 'autolock' }); // the once-a-minute check
  assert.equal((await ext('list')).items.length, 3);

  const { items } = await ext('list');
  await ext('delete', { id: items.find((i) => i.name === 'later').id });
  await ext('syncQuiet');
  assert.deepEqual(desktopNames(), ['from chrome', 'from desktop']);
});

test('logins saved while syncs are running are all kept', async () => {
  await Promise.all(
    Array.from({ length: 12 }, (_, n) => [
      ext('add', { payload: { name: `burst ${n}`, password: 'x' } }),
      ext('syncNow'),
    ]).flat()
  );
  await ext('syncQuiet');
  assert.equal(desktopNames().filter((n) => n.startsWith('burst')).length, 12);
});

test('an unchanged sync does not rewrite the desktop vault file', async () => {
  const before = fs.readFileSync(path.join(home, 'vault.json'), 'utf8');
  await ext('syncNow');
  assert.equal(fs.readFileSync(path.join(home, 'vault.json'), 'utf8'), before);
});

test('works with the desktop app closed, and catches up when it is back', async () => {
  link.server.close();
  link.server.closeAllConnections();
  await ext('add', { payload: { name: 'made offline', password: 'x' } });
  assert.equal((await ext('syncQuiet')).synced, false);
  link = await startBrowserLink();
  assert.equal((await ext('syncQuiet')).synced, true);
  assert.ok(desktopNames().includes('made offline'));
});
