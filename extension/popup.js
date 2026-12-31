// popup.js — the extension UI. Talks to the background service worker only via
// messages; it never touches the DEK or the master password beyond passing the
// typed password to the background for a single unlock.

const $ = (id) => document.getElementById(id);
const send = (msg) => new Promise((res) => chrome.runtime.sendMessage(msg, res));
async function call(msg) {
  const r = await send(msg);
  if (!r || !r.ok) throw new Error(r?.error || 'error');
  return r.data;
}

const SECTIONS = ['lockScreen', 'mainScreen', 'formScreen', 'auditScreen', 'connectScreen'];
function show(id) {
  for (const s of SECTIONS) $(s).hidden = s !== id;
}

let createMode = false;
let editId = null;
let allItems = [];

// --- init ------------------------------------------------------------------
init();
async function init() {
  const st = await call({ type: 'status' });
  $('lockBtn').hidden = !st.unlocked;
  $('connectOpen').hidden = st.unlocked || (await call({ type: 'syncStatus' })).connected;
  if (!st.hasVault) {
    createMode = true;
    $('lockMsg').textContent = 'Already use Vault PM on this PC? Connect to it below. Otherwise create a separate vault for this browser; its master password can never be recovered.';
    $('masterPw2').hidden = false;
    $('unlockBtn').textContent = 'Create vault';
    show('lockScreen');
  } else if (!st.unlocked) {
    createMode = false;
    $('lockMsg').textContent = 'Enter your master password to unlock.';
    $('masterPw2').hidden = true;
    $('unlockBtn').textContent = 'Unlock';
    show('lockScreen');
  } else {
    await openMain();
  }
  $('masterPw').focus();
}

// --- unlock / create -------------------------------------------------------
$('unlockBtn').addEventListener('click', unlockOrCreate);
$('masterPw').addEventListener('keydown', (e) => e.key === 'Enter' && unlockOrCreate());
$('masterPw2').addEventListener('keydown', (e) => e.key === 'Enter' && unlockOrCreate());

async function unlockOrCreate() {
  const pw = $('masterPw').value;
  $('lockErr').hidden = true;
  try {
    if (createMode) {
      if (pw.length < 1) throw new Error('password cannot be empty');
      if (pw !== $('masterPw2').value) throw new Error('passwords do not match');
      await call({ type: 'initVault', password: pw });
    } else {
      await call({ type: 'unlock', password: pw });
    }
    $('masterPw').value = $('masterPw2').value = '';
    $('lockBtn').hidden = false;
    await openMain();
  } catch (e) {
    $('lockErr').textContent = e.message;
    $('lockErr').hidden = false;
  }
}

$('lockBtn').addEventListener('click', async () => {
  await call({ type: 'lock' });
  init();
});

// --- main list -------------------------------------------------------------
async function openMain() {
  await checkPending();
  allItems = (await call({ type: 'list' })).items;
  renderList($('search').value);
  show('mainScreen');
  // Show what we have at once, then refresh if the desktop app has news.
  if ((await call({ type: 'syncQuiet' })).synced) {
    allItems = (await call({ type: 'list' })).items;
    renderList($('search').value);
  }
}

$('search').addEventListener('input', (e) => renderList(e.target.value));

function renderList(filter) {
  const list = $('list');
  list.textContent = '';
  const f = (filter || '').toLowerCase();
  const shown = allItems.filter(
    (i) => !f || `${i.name} ${i.username || ''} ${i.url || ''}`.toLowerCase().includes(f)
  );
  if (!shown.length) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = allItems.length ? 'No matches.' : 'Vault is empty — add your first login.';
    list.appendChild(p);
    return;
  }
  for (const i of shown) {
    const row = document.createElement('div');
    row.className = 'item';
    const n = document.createElement('div');
    n.className = 'n';
    n.textContent = i.name;
    row.appendChild(n);
    if (i.username) {
      const u = document.createElement('div');
      u.className = 'u';
      u.textContent = i.username;
      row.appendChild(u);
    }
    row.addEventListener('click', () => openForm(i.id));
    list.appendChild(row);
  }
}

// --- add / edit form -------------------------------------------------------
$('addBtn').addEventListener('click', () => openForm(null));
$('backBtn').addEventListener('click', openMain);

async function openForm(id) {
  editId = id;
  $('formErr').hidden = true;
  const fields = ['name', 'username', 'password', 'url', 'notes'];
  let item = { name: '', username: '', password: '', url: '', notes: '' };
  if (id) item = (await call({ type: 'get', id })).item;
  for (const f of fields) $('f_' + f).value = item[f] || '';
  $('f_password').type = 'password';
  $('formTitle').textContent = id ? 'Edit' : 'New login';
  $('delBtn').hidden = !id;
  $('fillBtn').hidden = !id;
  show('formScreen');
}

$('f_reveal').addEventListener('click', () => {
  const el = $('f_password');
  el.type = el.type === 'password' ? 'text' : 'password';
});
$('f_gen').addEventListener('click', async () => {
  const { password } = await call({ type: 'generate', opts: { length: 20 } });
  $('f_password').value = password;
  $('f_password').type = 'text';
});

$('saveBtn').addEventListener('click', async () => {
  const payload = {
    name: $('f_name').value.trim(),
    username: $('f_username').value.trim(),
    password: $('f_password').value,
    url: $('f_url').value.trim(),
    notes: $('f_notes').value.trim(),
  };
  if (!payload.name) {
    $('formErr').textContent = 'name is required';
    $('formErr').hidden = false;
    return;
  }
  try {
    if (editId) {
      const patch = {};
      for (const k of ['name', 'username', 'password', 'url', 'notes'])
        patch[k] = payload[k] === '' ? null : payload[k];
      await call({ type: 'update', id: editId, patch });
    } else {
      await call({ type: 'add', payload });
    }
    await openMain();
  } catch (e) {
    $('formErr').textContent = e.message;
    $('formErr').hidden = false;
  }
});

$('delBtn').addEventListener('click', async () => {
  if (!editId) return;
  if (!confirm('Delete this login? This cannot be undone.')) return;
  await call({ type: 'delete', id: editId });
  await openMain();
});

$('fillBtn').addEventListener('click', async () => {
  try {
    await call({ type: 'fillActiveTab', id: editId });
    window.close();
  } catch (e) {
    $('formErr').textContent = e.message;
    $('formErr').hidden = false;
  }
});

// --- audit -----------------------------------------------------------------
$('auditBtn').addEventListener('click', async () => {
  const a = await call({ type: 'audit' });
  const body = $('auditBody');
  body.textContent = '';
  const p = document.createElement('p');
  p.textContent = `Audited ${a.total} login(s) with passwords.`;
  body.appendChild(p);

  const block = (title, cls, lines) => {
    const h = document.createElement('div');
    h.className = cls;
    h.textContent = title;
    body.appendChild(h);
    const ul = document.createElement('ul');
    for (const l of lines) {
      const li = document.createElement('li');
      li.textContent = l;
      ul.appendChild(li);
    }
    body.appendChild(ul);
  };

  if (!a.reused.length) block('✓ No reused passwords', 'ok', []);
  else block(`⚠ ${a.reused.length} reused password(s)`, 'warn', a.reused.map((n) => n.join(', ')));
  if (!a.weak.length) block('✓ No weak passwords', 'ok', []);
  else block(`⚠ ${a.weak.length} weak password(s)`, 'warn', a.weak.map((w) => `${w.name} (~${w.bits} bits)`));

  show('auditScreen');
});
$('auditBack').addEventListener('click', openMain);

// --- footer generate (quick copy) ------------------------------------------
$('genBtn').addEventListener('click', async () => {
  const { password } = await call({ type: 'generate', opts: { length: 20 } });
  try {
    await navigator.clipboard.writeText(password);
    $('search').placeholder = 'copied a 20-char password to clipboard';
    setTimeout(() => ($('search').placeholder = 'Search…'), 2500);
  } catch {
    alert(password);
  }
});

// --- sync ------------------------------------------------------------------
function openConnect() {
  $('connectCode').value = '';
  $('connectErr').hidden = true;
  show('connectScreen');
  $('connectCode').focus();
}
async function doConnect() {
  $('connectErr').hidden = true;
  try {
    await call({ type: 'connectDesktop', code: $('connectCode').value });
    $('connectCode').value = '';
    await init();
  } catch (e) {
    $('connectErr').textContent = e.message;
    $('connectErr').hidden = false;
  }
}
$('connectOpen').addEventListener('click', openConnect);
$('connectBack').addEventListener('click', () => init());
$('connectBtn').addEventListener('click', doConnect);
$('connectCode').addEventListener('keydown', (e) => e.key === 'Enter' && doConnect());

$('syncBtn').addEventListener('click', async () => {
  if (!(await call({ type: 'syncStatus' })).connected) return openConnect();
  try {
    $('syncBtn').textContent = 'Syncing…';
    const r = await call({ type: 'syncNow' });
    allItems = (await call({ type: 'list' })).items;
    renderList($('search').value);
    $('search').placeholder = `synced — ${r.itemsAfter} item(s)`;
    setTimeout(() => ($('search').placeholder = 'Search…'), 2500);
  } catch (e) {
    // A refused code needs a fresh one; anything else is worth just reading.
    if (/refused this code/.test(e.message)) openConnect();
    alert('Sync failed: ' + e.message);
  } finally {
    $('syncBtn').textContent = 'Sync';
  }
});

// --- pending save banner ---------------------------------------------------
async function checkPending() {
  const { pending } = await call({ type: 'getPending' });
  const banner = $('pending');
  if (!pending) {
    banner.hidden = true;
    return;
  }
  $('pendingText').textContent = `Save login for ${pending.host}${pending.username ? ' (' + pending.username + ')' : ''}?`;
  banner.hidden = false;
}
$('pendingSave').addEventListener('click', async () => {
  await call({ type: 'confirmPending' });
  $('pending').hidden = true;
  await openMain();
});
$('pendingDismiss').addEventListener('click', async () => {
  await call({ type: 'dismissPending' });
  $('pending').hidden = true;
});
