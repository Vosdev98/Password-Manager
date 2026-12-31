// sync-server.js — the sync hub + client for cross-device sync over Tailscale.
//
// The hub (`pm sync-server`) runs on your always-on machine and exposes two
// authenticated endpoints over your tailnet:
//   GET  /vault  -> the current encrypted vault
//   POST /vault  -> merge the caller's encrypted vault in, persist, return merged
//
// Security:
//   * Binds to the Tailscale interface (100.64.0.0/10) and 127.0.0.1 only —
//     never 0.0.0.0 unless explicitly forced. Tailscale itself encrypts and
//     authenticates every connection (WireGuard + device identity); the payload
//     is also encrypted, so the vault is protected twice over in transit.
//   * A pre-shared bearer token (constant-time compared) gates every request.
//   * The merge enforces vault-lineage: a vault with a different vaultId is
//     rejected, so nothing can clobber yours.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { loadVault, saveVault, normalizeVault, vaultExists } from './vault.js';
import { mergeVaults, mergeSummary } from './sync.js';
import { baseDir, ensureBaseDir, writeFileAtomic, b64 } from './util.js';

const MAX_BODY = 8 * 1024 * 1024; // 8 MB cap on a vault upload

// --- sync config (~/.pm/sync.json: { token, url }) -------------------------
function syncConfigPath() {
  return path.join(baseDir(), 'sync.json');
}
export function loadSyncConfig() {
  try {
    return JSON.parse(fs.readFileSync(syncConfigPath(), 'utf8'));
  } catch {
    return {};
  }
}
export function saveSyncConfig(cfg) {
  ensureBaseDir();
  writeFileAtomic(syncConfigPath(), JSON.stringify(cfg, null, 2));
}

// --- Tailscale interface detection -----------------------------------------
// Tailscale hands each device an address in the 100.64.0.0/10 CGNAT range.
export function detectTailscaleIp() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const ni of list || []) {
      if (ni.family !== 'IPv4' || ni.internal) continue;
      const [a, b] = ni.address.split('.').map(Number);
      if (a === 100 && b >= 64 && b <= 127) return ni.address;
    }
  }
  return null;
}

// Constant-time token comparison (avoids timing side channels).
function tokenMatches(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// --- server ----------------------------------------------------------------
function syncPort(flags = {}) {
  return parseInt(flags.port || process.env.PM_SYNC_PORT || '8720', 10);
}

function ensureToken(flags = {}) {
  const cfg = loadSyncConfig();
  let token = flags.token || process.env.PM_SYNC_TOKEN || cfg.token;
  if (!token) {
    token = b64(crypto.randomBytes(32));
    saveSyncConfig({ ...cfg, token });
  }
  return token;
}

// The two authenticated endpoints. Only ciphertext passes through here, so the
// hub works the same whether or not the vault is unlocked.
function syncHandler(token) {
  return (req, res) => {
    const bearer = (req.headers['authorization'] || '').replace(/^Bearer\s+/i, '');
    if (!tokenMatches(bearer, token)) {
      return json(res, 401, { error: 'unauthorized' });
    }
    if (req.method === 'GET' && req.url === '/vault') {
      let v;
      try {
        v = loadVault();
      } catch (e) {
        return json(res, 404, { error: e.message });
      }
      return json(res, 200, v);
    }
    if (req.method === 'POST' && req.url === '/vault') {
      readBody(req)
        .then((incoming) => {
          normalizeVault(incoming);
          let current;
          try {
            current = loadVault();
          } catch {
            current = null;
          }
          // Don't let a token-bearing peer seed a fresh hub with an arbitrary
          // vault (which would then fail every legit device's lineage guard).
          if (!current) {
            return json(res, 409, { error: 'hub has no vault yet — run "pm init" on the hub first' });
          }
          const merged = mergeVaults(current, incoming);
          // The browser checks in every minute; only touch the file on a change.
          if (contentOf(merged) !== contentOf(current)) saveVault(merged);
          return json(res, 200, merged);
        })
        .catch((e) => {
          const tooLarge = e.message === 'TOO_LARGE';
          json(res, tooLarge ? 413 : 400, { error: tooLarge ? 'vault too large' : e.message });
          if (tooLarge) req.destroy(); // stop the rest of the oversized upload
        });
      return;
    }
    if (req.method === 'GET' && req.url === '/health') {
      return json(res, 200, { ok: true });
    }
    return json(res, 404, { error: 'not found' });
  };
}

const contentOf = (v) => JSON.stringify([v.items || [], v.tombstones || {}]);

/**
 * Loopback-only hub for the Chrome extension on this same machine, hosted by
 * the desktop app. Returns the one-line code the user pastes into the extension.
 * If the port is taken by another vault-pm hub using the same token (a second
 * copy, or "pm sync-server"), that hub does the job and the code still works.
 */
export async function startBrowserLink() {
  const port = syncPort();
  const token = ensureToken();
  const url = `http://127.0.0.1:${port}`;
  const code = `${url}#${token}`;
  const server = http.createServer(syncHandler(token));
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', resolve);
    });
    return { code, server };
  } catch (e) {
    if (e.code !== 'EADDRINUSE') throw e;
    const ours = await fetch(`${url}/health`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(2000),
    }).then((r) => r.ok, () => false);
    if (!ours) throw new Error(`port ${port} is in use by another program, so the browser cannot connect`);
    return { code, server: null };
  }
}

// --- other devices, over Tailscale ------------------------------------------
const TAILSCALE = {
  win32: ['C:\\Program Files\\Tailscale\\tailscale.exe'],
  darwin: ['/Applications/Tailscale.app/Contents/MacOS/Tailscale', '/usr/local/bin/tailscale', '/opt/homebrew/bin/tailscale'],
}[process.platform] || ['/usr/bin/tailscale'];

function tailscale(...args) {
  const bin = TAILSCALE.find((p) => fs.existsSync(p));
  if (!bin) throw new Error('Tailscale is not installed on this computer');
  return new Promise((resolve, reject) =>
    execFile(bin, args, { timeout: 15000, windowsHide: true }, (e, out, err) =>
      e ? reject(new Error('Tailscale said: ' + (String(err || out).trim().split('\n')[0] || e.message))) : resolve(out)
    )
  );
}

/**
 * Let the user's own Tailscale devices reach the loopback hub. Tailscale does
 * the listening ("serve", never "funnel", so tailnet only), which means this
 * program never opens a network port and needs no firewall exception.
 */
export async function startDeviceLink() {
  const { code } = await startBrowserLinkOnce();
  const port = syncPort();
  const ip = detectTailscaleIp();
  if (!ip) throw new Error('Tailscale is not connected. Open Tailscale, sign in, and try again');
  await tailscale('serve', '--bg', `--tcp=${port}`, `tcp://127.0.0.1:${port}`);
  return { code: `http://${ip}:${port}#${code.split('#')[1]}` };
}

// One hub per process, shared by the browser and device links.
let hub = null;
export function startBrowserLinkOnce() {
  hub ??= startBrowserLink().catch((e) => {
    hub = null; // allow another try
    throw e;
  });
  return hub;
}

function peer(cfg = loadSyncConfig()) {
  return cfg.peer || { url: cfg.url, token: cfg.token };
}

/** True when this computer syncs with a hub on another one. */
export function hasPeer() {
  const p = peer();
  return !!(p.url && p.token);
}

async function hubFetch(url, token, init = {}) {
  let res;
  try {
    res = await fetch(`${url}/vault`, {
      ...init,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    throw new Error('cannot reach the other computer. Check that Tailscale is on for both and Vault PM is open there');
  }
  if (res.status === 401) throw new Error('the other computer refused this code. Copy a new one from Connect devices');
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `sync failed: HTTP ${res.status}`);
  }
  return res.json();
}

/**
 * Make this computer share the vault of the one that issued `code`. A vault
 * created separately here has a different key and cannot be merged, so one that
 * holds logins is refused rather than replaced. Pasting a code again for the
 * same vault also picks up a master password changed on the other computer.
 */
export async function joinVault(code) {
  const m = /^(https?:\/\/[^\s#/]+)\/?#(\S+)$/.exec(String(code || '').trim());
  if (!m) throw new Error('that is not a connection code. Copy it from Connect devices on the other computer');
  const [, url, token] = m;
  const remote = await hubFetch(url, token);
  if (!remote.vaultId || !remote.wrappedKey || !remote.kdf) throw new Error('the other computer sent an invalid vault');
  normalizeVault(remote);
  const local = vaultExists() ? loadVault() : null;
  if (local && local.vaultId !== remote.vaultId && local.items.length)
    throw new Error(`this computer has its own vault with ${local.items.length} login(s). Nothing was changed`);
  const same = local && local.vaultId === remote.vaultId;
  saveVault(same ? mergeVaults(remote, local) : remote);
  saveSyncConfig({ ...loadSyncConfig(), peer: { url, token } });
}

export async function startSyncServer(flags = {}) {
  const port = syncPort(flags);
  const token = ensureToken(flags);
  const handler = syncHandler(token);

  const hosts = [];
  if (flags.host) hosts.push(flags.host);
  else {
    hosts.push('127.0.0.1');
    const ts = detectTailscaleIp();
    if (ts) hosts.push(ts);
    else
      process.stderr.write(
        'note: no Tailscale interface (100.64.0.0/10) found — binding 127.0.0.1 only.\n' +
        '      start Tailscale (or pass --host <ip>) so other devices can reach this hub.\n'
      );
  }

  const servers = hosts.map((h) => {
    const s = http.createServer(handler);
    s.listen(port, h);
    return { s, h };
  });

  process.stdout.write(`\nvault-pm sync hub listening on:\n`);
  for (const { h } of servers) process.stdout.write(`  http://${h}:${port}\n`);
  process.stdout.write(`\nsync token (set PM_SYNC_TOKEN on other devices, or use "pm sync-config"):\n  ${token}\n`);
  process.stdout.write('\nOn another device:\n');
  const shown = servers.find((x) => x.h !== '127.0.0.1') || servers[0];
  process.stdout.write(`  pm sync-config --url http://${shown.h}:${port} --token <token>\n  pm sync\n`);
  process.stdout.write('\nPress Ctrl-C to stop the hub.\n');

  const shutdown = () => {
    for (const { s } of servers) s.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

// --- client ----------------------------------------------------------------
export async function runSync(flags = {}) {
  const cfg = loadSyncConfig();
  const p = peer(cfg);
  const url = (flags.url || process.env.PM_SYNC_URL || p.url || '').replace(/\/$/, '');
  const token = flags.token || process.env.PM_SYNC_TOKEN || p.token;
  if (!url) throw new Error('no sync server configured — run "pm sync-config --url <url> --token <token>"');
  if (!token) throw new Error('no sync token — run "pm sync-config --token <token>" or set PM_SYNC_TOKEN');

  const sent = loadVault();
  const reply = await hubFetch(url, token, { method: 'POST', body: JSON.stringify(sent) });
  // Merge the reply into the vault as it is NOW: something may have been saved
  // here while the request was out. mergeVaults also refuses a foreign vault and
  // always keeps this device's own key material (see the H1 note in sync.js).
  const local = loadVault();
  const merged = mergeVaults(local, normalizeVault(reply));
  if (contentOf(merged) !== contentOf(local)) saveVault(merged);
  return mergeSummary(sent, merged);
}

// --- helpers ---------------------------------------------------------------
function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('vault too large'));
        req.destroy();
        return;
      }
      data += c;
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error('invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}
