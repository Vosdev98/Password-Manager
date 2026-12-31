// device-sync.test.js — two "computers" (separate PM_HOME folders and separate
// server processes) sharing one vault through the real UI endpoints.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-dev-'));
const procs = new Set();
after(() => {
  for (const p of procs) p.kill();
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});
const freePort = () =>
  new Promise((r) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => r(port));
    });
  });

async function computer(name) {
  const c = { home: path.join(root, name), port: await freePort(), hub: await freePort() };
  const env = { ...process.env, PM_HOME: c.home, PM_SYNC_PORT: String(c.hub) };
  for (const k of ['PM_SESSION', 'PM_VAULT', 'PM_SYNC_TOKEN', 'PM_SYNC_URL']) delete env[k];
  c.start = async () => {
    c.proc = spawn(process.execPath, [cli, 'serve', '--port', String(c.port)], { env, stdio: 'ignore' });
    procs.add(c.proc);
    for (let i = 0; i < 100; i++) {
      const page = await fetch(`http://127.0.0.1:${c.port}/`).then((r) => r.text(), () => null);
      if (page) return void (c.token = /const TOKEN = "([^"]+)"/.exec(page)[1]);
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error('server did not start');
  };
  c.stop = () => new Promise((r) => (c.proc.once('exit', r), c.proc.kill()));
  c.api = async (p, method = 'GET', body) => {
    const r = await fetch(`http://127.0.0.1:${c.port}/api${p}`, {
      method, headers: { 'X-PM-Token': c.token }, body: body && JSON.stringify(body),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error);
    return j;
  };
  c.names = async () => (await c.api('/items')).map((i) => i.name);
  await c.start();
  return c;
}

const PW = 'throwaway master';
const pc = await computer('pc');
const mac = await computer('mac');
await pc.api('/init', 'POST', { password: PW });
await pc.api('/items', 'POST', { name: 'from pc', password: 'p1' });
const { code } = await pc.api('/browser-link', 'POST');

test('a bad code changes nothing on a new computer', async () => {
  await assert.rejects(mac.api('/join', 'POST', { code: 'junk' }), /not a connection code/);
  await assert.rejects(mac.api('/join', 'POST', { code: code + 'x' }), /refused this code/);
  assert.equal((await mac.api('/status')).hasVault, false);
});

test('a new computer joins, unlocks with the same password, and syncs both ways', async () => {
  await mac.api('/join', 'POST', { code });
  assert.equal((await mac.api('/status')).unlocked, false);
  await mac.api('/unlock', 'POST', { password: PW });
  assert.deepEqual(await mac.names(), ['from pc']);

  await mac.api('/items', 'POST', { name: 'from mac', password: 'p2' });
  assert.deepEqual(await mac.api('/sync', 'POST'), { connected: true, ok: true });
  assert.deepEqual(await pc.names(), ['from mac', 'from pc']);

  const id = (await pc.api('/items')).find((i) => i.name === 'from pc').id;
  await pc.api('/items/delete', 'POST', { ids: [id] });
  await mac.api('/sync', 'POST');
  assert.deepEqual(await mac.names(), ['from mac']);
});

test('edits on both sides at once all survive', async () => {
  await Promise.all(
    Array.from({ length: 10 }, (_, n) => [
      mac.api('/items', 'POST', { name: `m${n}`, password: 'x' }),
      pc.api('/items', 'POST', { name: `p${n}`, password: 'x' }),
    ]).flat()
  );
  await mac.api('/sync', 'POST');
  assert.equal((await mac.names()).length, 21);
  assert.deepEqual(await mac.names(), await pc.names());
});

test('works while the main computer is off, then catches up', async () => {
  await pc.stop();
  await mac.api('/items', 'POST', { name: 'offline', password: 'x' });
  const s = await mac.api('/sync', 'POST');
  assert.equal(s.ok, false);
  assert.match(s.error, /cannot reach/);
  await pc.start(); // still locked: syncing needs no password
  assert.equal((await mac.api('/sync', 'POST')).ok, true);
  await pc.api('/unlock', 'POST', { password: PW });
  assert.ok((await pc.names()).includes('offline'));
});

test('a computer with its own logins is refused, and a locked one cannot be switched', async () => {
  const other = await computer('other');
  await other.api('/init', 'POST', { password: 'another one' });
  await other.api('/items', 'POST', { name: 'mine', password: 'x' });
  await assert.rejects(other.api('/join', 'POST', { code }), /own vault with 1 login/);
  assert.deepEqual(await other.names(), ['mine']);
  await other.api('/lock', 'POST');
  await assert.rejects(other.api('/join', 'POST', { code }), /locked/);
});
