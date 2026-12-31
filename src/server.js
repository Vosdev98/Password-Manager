// server.js — the local web UI (the "Bitwarden-style" front end).
//
// Designed to be launched headlessly (e.g. from DJ HQ's app launcher): it binds
// its port immediately and starts LOCKED, then you unlock in the browser — no
// terminal password prompt. If $PM_SESSION is set it starts already unlocked.
//
// Security posture:
//   * Binds to 127.0.0.1 and ::1 only (both loopback stacks) — never off-machine.
//   * The DEK lives only in this process's memory; auto-locks after inactivity.
//   * Every /api request carries a per-run token (X-PM-Token) embedded in the
//     served page — blocks CSRF from other sites open in your browser.
//   * Validates the Host header is loopback — blocks DNS-rebinding attacks.
//   * Strict CSP with a per-response script nonce; frame-ancestors none; no CORS.
//   * Failed unlocks are rate-limited (on top of the already-costly KDF).

import http from 'node:http';
import crypto from 'node:crypto';
import { randomBytes } from './crypto.js';
import {
  vaultExists,
  loadVault,
  saveVault,
  createVault,
  unlockWithPassword,
  decryptItems,
  addItem,
  updateItem,
  removeItem,
} from './vault.js';
import { resolveDek } from './session.js';
import { generatePassword, generatePassphrase } from './generator.js';
import { importItems } from './import.js';
import {
  startBrowserLinkOnce, startDeviceLink, joinVault, hasPeer, runSync, loadSyncConfig, saveSyncConfig,
} from './sync-server.js';
import { b64, sessionTtl } from './util.js';

// Floor for a master password created through the UI. The CLI only forbids an
// empty one, but there is no reason to let the one-shot first-run screen set
// something trivially guessable.
const MIN_MASTER_LEN = 8;

export async function startServer(flags = {}) {
  const port = parseInt(flags.port || process.env.PM_PORT || '8710', 10);
  const uiToken = b64(randomBytes(24));

  // Start unlocked only if a valid session token is supplied; otherwise start
  // locked and let the browser unlock. NEVER prompt the terminal (headless-safe).
  const state = { dek: null, lastActivity: Date.now(), fails: 0 };
  const sessionToken = flags.session || process.env.PM_SESSION;
  if (sessionToken) {
    try {
      state.dek = resolveDek(sessionToken);
    } catch {
      /* stay locked; unlock in the browser */
    }
  }

  const ttlMs = sessionTtl() * 1000;
  const idleTimer = setInterval(() => {
    if (state.dek && Date.now() - state.lastActivity > ttlMs) {
      state.dek.fill(0);
      state.dek = null;
    }
  }, 15000);
  if (idleTimer.unref) idleTimer.unref();

  // The hub and the Tailscale link run only once the user has asked for them.
  const cfg = loadSyncConfig();
  const warn = (e) => process.stderr.write(`sync: ${e.message}\n`);
  if (cfg.devices) startDeviceLink().catch(warn);
  else if (cfg.browser) startBrowserLinkOnce().catch(warn);

  // If this computer joined a vault on another one, keep the two in step.
  // One sync at a time; a request made meanwhile gets a fresh run afterwards.
  let running = null;
  let again = null;
  state.sync = () => {
    if (!hasPeer() || !vaultExists()) return Promise.resolve({ connected: false });
    const run = () => runSync().then(() => ({ connected: true, ok: true }), (e) => ({ connected: true, ok: false, error: e.message }));
    if (!running) return (running = run().finally(() => (running = null)));
    return (again ??= running.then(() => { again = null; return state.sync(); }));
  };
  state.sync();
  const syncTimer = setInterval(() => state.sync(), 60000);
  if (syncTimer.unref) syncTimer.unref();

  const handler = (req, res) => {
    if (!hostAllowed(req.headers.host)) {
      res.writeHead(421).end('Misdirected Request');
      return;
    }

    if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
      const nonce = b64(randomBytes(16));
      const html = PAGE.replace('__PM_TOKEN__', uiToken).replace('__NONCE__', nonce);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy':
          `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; ` +
          `connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
      });
      res.end(html);
      return;
    }

    if (req.url.startsWith('/api/')) {
      if (!tokenMatches(req.headers['x-pm-token'], uiToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' }).end('{"error":"forbidden"}');
        return;
      }
      handleApi(req, res, state).catch((e) => sendJson(res, 500, { error: e.message }));
      return;
    }

    res.writeHead(404).end('Not found');
  };

  // Bind both loopback stacks so http://localhost:<port> works whether the
  // browser resolves localhost to 127.0.0.1 or ::1 — without exposing any
  // non-loopback interface.
  const servers = [];
  for (const host of ['127.0.0.1', '::1']) {
    const s = http.createServer(handler);
    s.on('error', (e) => {
      if (e.code !== 'EADDRINUSE' && e.code !== 'EADDRNOTAVAIL') throw e;
    });
    s.listen(port, host);
    servers.push(s);
  }

  process.stdout.write(`\nvault-pm web UI: http://localhost:${port}\n`);
  process.stdout.write(
    state.dek
      ? 'started (unlocked from $PM_SESSION). Press Ctrl-C to stop.\n'
      : 'started LOCKED — open the URL and unlock with your master password. Ctrl-C to stop.\n'
  );

  const shutdown = () => {
    if (state.dek) state.dek.fill(0);
    for (const s of servers) s.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

// Accept only loopback Host headers (handles IPv6 brackets).
function hostAllowed(hostHeader) {
  let h = (hostHeader || '').trim();
  if (h.startsWith('[')) h = h.slice(1, h.indexOf(']')); // [::1]:port -> ::1
  else h = h.split(':')[0];
  return ['127.0.0.1', 'localhost', '::1'].includes(h);
}

function tokenMatches(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

async function handleApi(req, res, state) {
  state.lastActivity = Date.now();
  const url = new URL(req.url, 'http://127.0.0.1');
  const parts = url.pathname.split('/').filter(Boolean); // ['api', ...]

  // ---- first run: create the vault (allowed while locked, once) ----
  // The app is launched by double-clicking an icon, so there is no terminal to
  // run "pm init" in — the very first launch has to be able to create a vault.
  // Refuses outright if one already exists: overwriting is destructive and
  // stays a deliberate CLI-only act (pm init --force).
  if (req.method === 'POST' && parts[1] === 'init') {
    if (vaultExists()) return sendJson(res, 409, { error: 'a vault already exists on this machine' });
    const body = await readBody(req);
    const pw = String(body.password || '');
    if (pw.length < MIN_MASTER_LEN) {
      return sendJson(res, 400, { error: `master password must be at least ${MIN_MASTER_LEN} characters` });
    }
    const { dek } = createVault(pw);
    state.dek = dek;
    state.fails = 0;
    return sendJson(res, 201, { created: true, unlocked: true });
  }

  // ---- share the vault of another computer (first run, or while unlocked) ----
  if (req.method === 'POST' && parts[1] === 'join') {
    const { code } = await readBody(req);
    if (vaultExists() && !state.dek) return sendJson(res, 401, { error: 'locked' });
    try {
      await joinVault(code);
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
    if (state.dek) state.dek.fill(0);
    state.dek = null; // unlock again, with the shared vault's master password
    return sendJson(res, 200, { joined: true });
  }

  // ---- unlock / lock / status (allowed while locked) ----
  if (req.method === 'POST' && parts[1] === 'unlock') {
    const body = await readBody(req);
    if (!vaultExists()) return sendJson(res, 400, { error: 'no vault — run "pm init" first' });
    try {
      const dek = unlockWithPassword(String(body.password || ''), loadVault());
      state.dek = dek;
      state.fails = 0;
      return sendJson(res, 200, { unlocked: true });
    } catch {
      state.fails++;
      await delay(Math.min(2000, 200 * state.fails)); // throttle brute force
      return sendJson(res, 401, { error: 'invalid master password' });
    }
  }
  if (req.method === 'POST' && parts[1] === 'lock') {
    if (state.dek) state.dek.fill(0);
    state.dek = null;
    return sendJson(res, 200, { locked: true });
  }
  if (req.method === 'GET' && parts[1] === 'status') {
    let count = 0;
    try {
      count = vaultExists() ? loadVault().items.length : 0;
    } catch {
      /* ignore */
    }
    return sendJson(res, 200, { unlocked: !!state.dek, hasVault: vaultExists(), count });
  }

  // ---- everything below requires an unlocked session ----
  if (!state.dek) return sendJson(res, 401, { error: 'locked' });
  const dek = state.dek;

  if (req.method === 'POST' && parts[1] === 'generate') {
    const opts = await readBody(req);
    return sendJson(res, 200, opts.passphrase ? generatePassphrase(opts) : generatePassword(opts));
  }

  // Start the loopback hub and hand over the code to paste in the extension.
  if (req.method === 'POST' && parts[1] === 'browser-link') {
    const { code } = await startBrowserLinkOnce();
    saveSyncConfig({ ...loadSyncConfig(), browser: true });
    return sendJson(res, 200, { code });
  }
  if (req.method === 'POST' && parts[1] === 'device-link') {
    const { code } = await startDeviceLink();
    saveSyncConfig({ ...loadSyncConfig(), devices: true });
    return sendJson(res, 200, { code });
  }
  if (req.method === 'POST' && parts[1] === 'sync') return sendJson(res, 200, await state.sync());

  if (req.method === 'POST' && parts[1] === 'import') {
    const body = await readBody(req);
    let parsed;
    try {
      parsed = importItems(String(body.text || ''), body.format);
    } catch (e) {
      return sendJson(res, 400, { error: 'could not parse: ' + e.message });
    }
    const vault = loadVault();
    let n = 0;
    for (const it of parsed) {
      if (!it.name) continue;
      addItem(vault, dek, it);
      n++;
    }
    saveVault(vault);
    state.sync();
    return sendJson(res, 200, { imported: n });
  }

  if (parts[1] === 'items') {
    const id = parts[2];
    if (req.method === 'GET' && !id) {
      const items = decryptItems(loadVault(), dek)
        .map(({ password, totp, notes, ...rest }) => rest)
        .sort((a, b) => (a.name || '').localeCompare(b.name || ''));
      return sendJson(res, 200, items);
    }
    if (req.method === 'GET' && id) {
      const item = decryptItems(loadVault(), dek).find((i) => i.id === id);
      return item ? sendJson(res, 200, item) : sendJson(res, 404, { error: 'not found' });
    }
    // Bulk delete: one load and one save, so it either all happens or none does.
    if (req.method === 'POST' && id === 'delete') {
      const { ids } = await readBody(req);
      if (!Array.isArray(ids) || !ids.length) return sendJson(res, 400, { error: 'nothing selected' });
      const vault = loadVault();
      const deleted = ids.filter((x) => removeItem(vault, x)).length;
      if (deleted) saveVault(vault);
      state.sync();
      return sendJson(res, 200, { deleted });
    }
    if (req.method === 'POST' && !id) {
      const body = await readBody(req); // before loadVault: a browser sync may land while we wait
      const vault = loadVault();
      if (!body.name) return sendJson(res, 400, { error: 'name required' });
      const item = addItem(vault, dek, body);
      saveVault(vault);
      state.sync();
      return sendJson(res, 201, item);
    }
    if (req.method === 'PUT' && id) {
      const body = await readBody(req);
      const vault = loadVault();
      const item = updateItem(vault, dek, id, body);
      saveVault(vault);
      state.sync();
      return sendJson(res, 200, item);
    }
    if (req.method === 'DELETE' && id) {
      const vault = loadVault();
      const ok = removeItem(vault, id);
      saveVault(vault);
      state.sync();
      return sendJson(res, ok ? 200 : 404, { ok });
    }
  }

  return sendJson(res, 404, { error: 'no such endpoint' });
}

function sendJson(res, code, obj) {
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 16 * 1024 * 1024) {
        reject(new Error('body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        reject(new Error('invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

// The page builds the DOM with textContent (never innerHTML) so stored values
// can never inject markup. The only server-injected values are the API token
// and the CSP nonce.
const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>vault-pm</title>
<style>
  :root { color-scheme: dark; --bg:#15171c; --panel:#1e2128; --line:#2c3039; --fg:#e7e9ee; --mut:#8b90a0; --acc:#5b8def; --danger:#e05563; --ok:#4fbf7b; }
  * { box-sizing: border-box; }
  html, body { height:100%; }
  body { margin:0; font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); display:flex; flex-direction:column; }
  header { flex:0 0 auto; display:flex; align-items:center; gap:10px; padding:12px 18px; border-bottom:1px solid var(--line); }
  header h1 { font-size:16px; margin:0; font-weight:600; letter-spacing:.3px; }
  header .status { margin-left:auto; color:var(--mut); font-size:13px; display:flex; gap:10px; align-items:center; }
  /* fill whatever the header leaves; a hard-coded header height was off by a
     pixel at some font sizes and put a scrollbar on the whole window */
  main { display:grid; grid-template-columns:300px 1fr; flex:1 1 auto; min-height:0; }
  #left { border-right:1px solid var(--line); display:flex; flex-direction:column; min-height:0; }
  #top { display:flex; gap:8px; margin:12px; }
  #pickBar { display:flex; gap:8px; margin:0 12px 12px; align-items:center; }
  #pickBar button { flex:1; padding:6px 8px; font-size:13px; }
  button:disabled { opacity:.45; cursor:default; }
  .row.pick { display:flex; gap:10px; align-items:center; }
  .row.pick > div { min-width:0; overflow:hidden; text-overflow:ellipsis; }
  .row.pick input { width:auto; flex:none; pointer-events:none; }
  #search { min-width:0; padding:9px 11px; background:var(--panel); border:1px solid var(--line); border-radius:8px; color:var(--fg); }
  #list { overflow:auto; flex:1; }
  .row { padding:10px 16px; cursor:pointer; border-bottom:1px solid var(--line); }
  .row:hover { background:var(--panel); }
  .row.sel { background:#252a34; border-left:3px solid var(--acc); padding-left:13px; }
  .row .n { font-weight:600; }
  .row .u { color:var(--mut); font-size:13px; }
  #right { padding:22px; overflow:auto; }
  .field { margin-bottom:14px; max-width:560px; }
  .field label { display:block; color:var(--mut); font-size:12px; text-transform:uppercase; letter-spacing:.5px; margin-bottom:4px; }
  .field .val { display:flex; gap:8px; align-items:center; }
  input, textarea { width:100%; padding:9px 11px; background:var(--panel); border:1px solid var(--line); border-radius:8px; color:var(--fg); font:inherit; }
  textarea { min-height:120px; resize:vertical; font-family:ui-monospace,Consolas,monospace; }
  button { padding:8px 13px; background:var(--panel); border:1px solid var(--line); border-radius:8px; color:var(--fg); cursor:pointer; font:inherit; }
  button:hover { border-color:var(--acc); }
  button.primary { background:var(--acc); border-color:var(--acc); color:#fff; }
  button.danger { color:var(--danger); border-color:#43323a; }
  .bar { display:flex; gap:8px; margin:8px 0 20px; flex-wrap:wrap; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  .muted { color:var(--mut); }
  .pill { font-size:12px; color:var(--mut); }
  #setup { flex:0 1 auto; overflow:auto; }
  #lock, #setup { max-width:360px; margin:8vh auto; text-align:center; padding:0 20px; }
  #lock h2, #setup h2 { font-weight:600; }
  #lock input, #setup input { margin:14px 0 0; text-align:center; }
  #setup { margin:20px auto !important; }
  #setup button { margin-top:14px; }
  #lockErr, #setupErr { color:var(--danger); font-size:14px; min-height:18px; }
  #setup .warn { color:var(--fg); background:#2a2320; border:1px solid #43323a; border-radius:8px; padding:10px 12px; font-size:13px; text-align:left; }
  .hide { display:none !important; }
</style>
</head>
<body>
<header>
  <h1>🔒 vault-pm</h1>
  <span class="status"><span id="statusText">…</span><button id="lockBtn" class="hide">Lock</button></span>
</header>

<section id="setup" class="hide">
  <h2>Create your vault</h2>
  <p class="muted">Nothing is stored on this machine yet. Choose a master password to create your vault.</p>
  <p class="warn">This password is the <strong>only</strong> thing that can decrypt your vault. It is never stored anywhere and <strong>cannot be recovered</strong> — write it down somewhere safe before you continue.</p>
  <input id="newMaster" type="password" placeholder="Master password" autocomplete="new-password" />
  <input id="newMaster2" type="password" placeholder="Confirm master password" autocomplete="new-password" />
  <button id="createBtn" class="primary" style="width:100%">Create vault</button>
  <p id="setupErr"></p>
  <p class="muted" style="border-top:1px solid var(--line);padding-top:18px">Already use Vault PM on another computer? Open Connect devices there and paste the code here to share the same vault.</p>
  <input id="joinCode" type="password" placeholder="Connection code" autocomplete="off" />
  <button id="joinBtn" style="width:100%">Connect to that vault</button>
  <p id="joinErr" style="color:var(--danger);font-size:14px"></p>
</section>

<section id="lock" class="hide">
  <h2>Unlock your vault</h2>
  <p class="muted">Enter your master password. It stays on this machine.</p>
  <input id="master" type="password" placeholder="Master password" autocomplete="off" autofocus />
  <button id="unlockBtn" class="primary" style="width:100%">Unlock</button>
  <p id="lockErr"></p>
</section>

<main id="app" class="hide">
  <div id="left">
    <div id="top"><input id="search" placeholder="Search…" autocomplete="off" /><button id="pickBtn">Select</button></div>
    <div id="pickBar" class="hide"><button id="pickAll"></button><button id="pickDel" class="danger"></button></div>
    <div id="list"></div>
  </div>
  <div id="right"><p class="muted">Select an item, add one, or Import your passwords.</p></div>
</main>

<script nonce="__NONCE__">
const TOKEN = "__PM_TOKEN__";
const api = (path, opts={}) => fetch("/api"+path, {
  ...opts,
  headers: { "Content-Type":"application/json", "X-PM-Token":TOKEN, ...(opts.headers||{}) },
}).then(async r => { const j = await r.json().catch(()=>({})); if(!r.ok) { if (r.status===401 && j.error==="locked") autoLocked(); throw new Error(j.error||r.status); } return j; });

const $ = (id) => document.getElementById(id);
const el = (tag, props={}, kids=[]) => { const n=document.createElement(tag); Object.assign(n, props); for(const k of [].concat(kids)) if(k) n.append(k); return n; };
let items = [], selId = null, filter = "";

async function boot() {
  const st = await api("/status");
  if (st.unlocked) { showApp(); await refresh(); }
  else if (!st.hasVault) showSetup();   // first run — no vault on this machine yet
  else showLock();
}
function only(id) { for (const s of ["setup","lock","app"]) $(s).classList.toggle("hide", s !== id); }
function showSetup() { only("setup"); $("lockBtn").classList.add("hide"); $("statusText").textContent = "first run"; $("newMaster").focus(); }
function showLock() { only("lock"); $("lockBtn").classList.add("hide"); $("statusText").textContent = "locked"; $("master").focus(); }
// The server auto-locks when idle, and the page only learns of it when a request
// is refused. Say so and ask for the master password. The right-hand pane is
// left alone on purpose: an unsaved form (which may hold a freshly generated
// password already used on a site) is still there after unlocking.
function autoLocked() { showLock(); $("lockErr").textContent = "Locked after inactivity. Unlock to carry on where you left off."; }
// Click handlers run unattended, so without this a failure is invisible.
const guard = (fn) => async () => { try { await fn(); } catch(e) { if (e.message !== "locked") alert("That did not work: " + e.message); } };
function showApp() { only("app"); $("lockBtn").classList.remove("hide"); $("statusText").textContent = "unlocked · local only"; }

async function doCreate() {
  const a = $("newMaster").value, b = $("newMaster2").value;
  $("setupErr").textContent = "";
  if (a.length < 8) { $("setupErr").textContent = "use at least 8 characters"; return; }
  if (a !== b) { $("setupErr").textContent = "the two entries do not match"; return; }
  try {
    await api("/init", { method:"POST", body: JSON.stringify({ password: a }) });
    $("newMaster").value = ""; $("newMaster2").value = "";
    showApp(); await refresh();
  } catch(e) { $("setupErr").textContent = e.message; }
}
$("createBtn").addEventListener("click", doCreate);
for (const id of ["newMaster","newMaster2"]) $(id).addEventListener("keydown", e => { if (e.key === "Enter") doCreate(); });

async function join(input, err) {
  err.textContent = "";
  try { await api("/join", { method:"POST", body: JSON.stringify({ code: input.value }) }); }
  catch(e) { err.textContent = e.message; return; }
  input.value = ""; items = []; selId = null; setPicking(false); $("right").textContent = "";
  showLock(); $("lockErr").textContent = "Connected. Unlock with the master password from your other computer.";
}
$("joinBtn").addEventListener("click", () => join($("joinCode"), $("joinErr")));
$("joinCode").addEventListener("keydown", e => { if (e.key === "Enter") $("joinBtn").click(); });

// Ask for a sync with the other computer, then show whatever it brought.
async function pull() {
  if ($("app").classList.contains("hide")) return;
  const s = await api("/sync", { method:"POST" });
  if ($("app").classList.contains("hide")) return;
  if (s.connected) { $("statusText").textContent = s.ok ? "unlocked · synced" : "unlocked · other computer offline"; $("statusText").title = s.error || ""; }
  await refresh();
}

async function doUnlock() {
  $("lockErr").textContent = "";
  try { await api("/unlock", { method:"POST", body: JSON.stringify({ password: $("master").value }) }); $("master").value=""; showApp(); await refresh(); pull().catch(()=>{}); }
  catch(e) { $("lockErr").textContent = e.message; }
}
$("unlockBtn").addEventListener("click", doUnlock);
$("master").addEventListener("keydown", e => { if (e.key === "Enter") doUnlock(); });
$("lockBtn").addEventListener("click", async () => { await api("/lock", { method:"POST" }); items=[]; selId=null; setPicking(false); $("list").textContent=""; $("right").textContent=""; showLock(); });

async function refresh() {
  items = await api("/items");
  if (picked) { const ids = new Set(items.map(i => i.id)); for (const id of picked) if (!ids.has(id)) picked.delete(id); }
  renderList();
}

// ---- select mode: tick several items, then delete them together ----
let picked = null; // a Set of item ids while selecting, otherwise null
function setPicking(on) { picked = on ? new Set() : null; $("pickBtn").textContent = on ? "Done" : "Select"; $("pickBar").classList.toggle("hide", !on); renderList(); }
function shownItems() {
  const f = filter.toLowerCase();
  return items.filter(i => !f || \`\${i.name} \${i.username||""} \${i.url||""}\`.toLowerCase().includes(f));
}
function updatePickBar() {
  if (!picked) return;
  const shown = shownItems(), all = shown.length > 0 && shown.every(i => picked.has(i.id));
  $("pickAll").textContent = (all ? "Untick " : "Tick ") + (filter ? "these " : "all ") + shown.length;
  $("pickAll").disabled = !shown.length;
  $("pickDel").textContent = "Delete " + picked.size;
  $("pickDel").disabled = !picked.size;
}
$("pickBtn").addEventListener("click", () => setPicking(!picked));
$("pickAll").addEventListener("click", () => {
  const shown = shownItems(), all = shown.every(i => picked.has(i.id));
  for (const i of shown) if (all) picked.delete(i.id); else picked.add(i.id);
  renderList();
});
$("pickDel").addEventListener("click", guard(async () => {
  // Ticks survive a change of search, so name what is going, not just a number.
  const gone = items.filter(i => picked.has(i.id));
  const names = gone.slice(0, 12).map(i => "  " + (i.name || "(unnamed)") + (i.username ? " (" + i.username + ")" : ""));
  if (gone.length > 12) names.push("  and " + (gone.length - 12) + " more");
  if (!gone.length || !confirm("Delete " + gone.length + " item" + (gone.length === 1 ? "" : "s") + "? This cannot be undone.\\n\\n" + names.join("\\n"))) return;
  const res = await api("/items/delete", { method:"POST", body: JSON.stringify({ ids: gone.map(i => i.id) }) });
  if (selId && picked.has(selId)) selId = null;
  setPicking(false);
  $("right").textContent = "";
  $("right").append(el("p", { className:"muted", textContent:"Deleted " + res.deleted + " item" + (res.deleted === 1 ? "." : "s.") }));
  await refresh();
}));

function renderList() {
  const list = $("list"), top = list.scrollTop; list.textContent = "";
  const shown = shownItems();
  for (const i of shown) {
    const row = el("div", { className: "row" + (i.id===selId && !picked ? " sel":"") });
    const text = el("div");
    text.append(el("div", { className:"n", textContent: i.name || "(unnamed)" }));
    if (i.username) text.append(el("div", { className:"u", textContent: i.username }));
    if (picked) {
      row.classList.add("pick");
      const box = el("input", { type:"checkbox", checked: picked.has(i.id) });
      row.append(box);
      row.onclick = () => { box.checked = !box.checked; if (box.checked) picked.add(i.id); else picked.delete(i.id); updatePickBar(); };
    } else row.onclick = () => select(i.id);
    row.append(text);
    list.append(row);
  }
  if (picked) { updatePickBar(); list.scrollTop = top; return; }
  list.append(el("div", { className:"row", style:"color:var(--acc);text-align:center", textContent:"+ Add item", onclick:()=>showEdit(null) }));
  list.append(el("div", { className:"row", style:"color:var(--acc);text-align:center", textContent:"⇪ Import passwords", onclick:showImport }));
  list.append(el("div", { className:"row", style:"color:var(--acc);text-align:center", textContent:"🔗 Connect browser", onclick:guard(showConnect) }));
  list.append(el("div", { className:"row", style:"color:var(--acc);text-align:center", textContent:"📱 Connect devices", onclick:guard(showDevices) }));
  list.scrollTop = top;
  // never replace an open form: it may hold an unsaved generated password
  if (!shown.length && !items.length && !$("right").querySelector("input,textarea")) $("right").innerHTML = '<p class="muted">Vault is empty — Add an item or Import your passwords.</p>';
}

async function select(id) { selId = id; renderList(); showItem(await api("/items/"+id)); }

function copyBtn(text) {
  const b = el("button", { textContent:"Copy" });
  b.onclick = () => navigator.clipboard.writeText(text).then(()=>{ b.textContent="Copied"; setTimeout(()=>b.textContent="Copy",1200); });
  return b;
}

function showItem(item) {
  const r = $("right"); r.textContent = "";
  r.append(el("h2", { textContent: item.name, style:"margin:0 0 6px" }));
  r.append(el("div", { className:"pill", textContent:"updated "+ new Date(item.updatedAt).toLocaleString() }));
  const bar = el("div", { className:"bar" });
  bar.append(el("button", { className:"primary", textContent:"Edit", onclick:()=>showEdit(item) }));
  bar.append(el("button", { className:"danger", textContent:"Delete", onclick:()=>del(item) }));
  r.append(bar);
  for (const f of ["username","password","url","totp","notes"]) {
    if (!item[f]) continue;
    const field = el("div", { className:"field" });
    field.append(el("label", { textContent:f }));
    const val = el("div", { className:"val" });
    if (f==="password" || f==="totp") {
      const span = el("span", { className:"mono", textContent:"••••••••" });
      let shown = false;
      const eye = el("button", { textContent:"Reveal" });
      eye.onclick = () => { shown = !shown; span.textContent = shown ? item[f] : "••••••••"; eye.textContent = shown ? "Hide" : "Reveal"; };
      val.append(span, eye, copyBtn(item[f]));
    } else val.append(el("span", { className:"mono", textContent:item[f] }), copyBtn(item[f]));
    field.append(val); r.append(field);
  }
}

function showEdit(item) {
  const isNew = !item; item = item || {};
  const r = $("right"); r.textContent = "";
  r.append(el("h2", { textContent: isNew ? "New item" : "Edit "+item.name, style:"margin:0 0 16px" }));
  const inputs = {};
  for (const f of ["name","username","password","url","totp","notes"]) {
    const field = el("div", { className:"field" });
    field.append(el("label", { textContent:f + (f==="name"?" *":"") }));
    const input = f==="notes" ? el("textarea", { style:"min-height:70px" }) : el("input", { type:"text" });
    input.value = item[f] || ""; inputs[f] = input;
    if (f==="password") {
      const val = el("div", { className:"val" });
      const gen = el("button", { textContent:"Generate" });
      gen.onclick = guard(async () => { const g = await api("/generate", { method:"POST", body: JSON.stringify({ length:20 }) }); input.value = g.password; });
      val.append(input, gen); field.append(val);
    } else field.append(input);
    r.append(field);
  }
  const bar = el("div", { className:"bar" });
  bar.append(el("button", { className:"primary", textContent:"Save", onclick: guard(async () => {
    const body = {}; for (const f in inputs) body[f] = inputs[f].value;
    if (!body.name) { alert("name is required"); return; }
    if (isNew) { const it = await api("/items", { method:"POST", body: JSON.stringify(body) }); await refresh(); select(it.id); }
    else { await api("/items/"+item.id, { method:"PUT", body: JSON.stringify(body) }); await refresh(); select(item.id); }
  })}));
  bar.append(el("button", { textContent:"Cancel", onclick: () => item.id ? select(item.id) : ($("right").textContent="") }));
  r.append(bar);
}

function showImport() {
  selId = null; renderList();
  const r = $("right"); r.textContent = "";
  r.append(el("h2", { textContent:"Import passwords", style:"margin:0 0 6px" }));
  r.append(el("p", { className:"muted", textContent:"Paste a CSV exported from Chrome/Edge/Bitwarden (or a vault-pm JSON export), or choose a file. Nothing leaves this machine." }));
  const file = el("input", { type:"file", accept:".csv,.json,.txt", style:"margin:8px 0" });
  const ta = el("textarea", { placeholder:"name,url,username,password,note\\nGitHub,https://github.com,me,•••,", style:"min-height:180px" });
  file.onchange = () => { const f = file.files[0]; if (!f) return; const rd = new FileReader(); rd.onload = () => ta.value = rd.result; rd.readAsText(f); };
  r.append(file, ta);
  const bar = el("div", { className:"bar" });
  const status = el("span", { className:"muted" });
  bar.append(el("button", { className:"primary", textContent:"Import", onclick: async () => {
    status.textContent = "importing…";
    try { const res = await api("/import", { method:"POST", body: JSON.stringify({ text: ta.value }) }); status.textContent = \`imported \${res.imported} item(s)\`; await refresh(); }
    catch(e) { status.textContent = "error: " + e.message; }
  }}));
  bar.append(el("button", { textContent:"Cancel", onclick: () => $("right").textContent="" }), status);
  r.append(bar);
  const tip = el("p", { className:"pill", style:"margin-top:18px" });
  tip.append(document.createTextNode("Chrome: "), el("span", { className:"mono", textContent:"chrome://password-manager/settings" }), document.createTextNode(" → Export passwords → save the CSV → choose it above."));
  r.append(tip);
}

async function showConnect() {
  const { code } = await api("/browser-link", { method:"POST" });
  selId = null; renderList();
  const r = $("right"); r.textContent = "";
  r.append(el("h2", { textContent:"Connect the Chrome extension", style:"margin:0 0 6px" }));
  r.append(el("p", { className:"muted", textContent:"Copy this code, open the vault-pm extension in Chrome, choose Connect to desktop app and paste it. You only do this once." }));
  const val = el("div", { className:"val" });
  val.append(el("input", { type:"text", readOnly:true, value:code, className:"mono" }), copyBtn(code));
  r.append(el("div", { className:"field" }, [val]));
  r.append(el("p", { className:"muted", textContent:"The extension unlocks with this vault's master password. Changes sync both ways while this app is open. Keep the code private: it does not reveal passwords, but whoever has it can change or delete items from this PC." }));
}
// Pick up logins saved in Chrome when the user comes back to this window.
window.addEventListener("focus", () => { pull().catch(()=>{}); });

async function showDevices() {
  selId = null; renderList();
  const r = $("right"); r.textContent = "";
  r.append(el("h2", { textContent:"Connect your other devices", style:"margin:0 0 6px" }));
  r.append(el("p", { className:"muted", textContent:"Uses your private Tailscale network. Tailscale must be on for both devices. This computer holds the main copy, so keep Vault PM open here for the others to sync." }));
  const out = el("div");
  const show = el("button", { className:"primary", textContent:"Show a code for another device" });
  show.onclick = guard(async () => {
    show.disabled = true;
    try {
      const { code } = await api("/device-link", { method:"POST" });
      const val = el("div", { className:"val" });
      val.append(el("input", { type:"text", readOnly:true, value:code, className:"mono" }), copyBtn(code));
      out.textContent = ""; out.append(el("div", { className:"field", style:"margin-top:14px" }, [val]));
      out.append(el("p", { className:"muted", textContent:"On the other device, choose Connect instead of creating a vault, paste this code, and unlock with this vault's master password. Keep the code private: it does not reveal passwords, but a device on your Tailscale network that has it can change or delete items." }));
    } finally { show.disabled = false; }
  });
  r.append(el("div", { className:"bar" }, [show]), out);
  r.append(el("p", { className:"muted", textContent:"Or make this computer share the vault of another one:", style:"margin-top:26px" }));
  const code = el("input", { type:"password", placeholder:"Connection code", autocomplete:"off" });
  const err = el("p", { style:"color:var(--danger);font-size:14px" });
  const val = el("div", { className:"val" });
  val.append(code, el("button", { textContent:"Connect", onclick:() => join(code, err) }));
  r.append(el("div", { className:"field" }, [val]), err);
}

async function del(item) {
  if (!confirm('Delete "'+item.name+'"? This cannot be undone.')) return;
  await api("/items/"+item.id, { method:"DELETE" });
  selId = null; $("right").innerHTML = '<p class="muted">Deleted.</p>'; refresh();
}

$("search").addEventListener("input", e => { filter = e.target.value; renderList(); });
boot();
</script>
</body>
</html>`;
