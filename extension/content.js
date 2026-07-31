// content.js — runs on every page. Two jobs:
//   1) Inline autofill: show a small key button on login fields; clicking fills
//      a stored credential for this site.
//   2) Save detection: when a login form is submitted with a credential the
//      vault doesn't already have, ask the background to offer saving it.
//
// This script never handles the master password or the DEK. It requests a
// specific credential from the background only when the user clicks to fill.

(() => {
  const host = location.hostname;
  let btn = null;
  let menu = null;
  let curUser = null;
  let curPass = null;

  const isVisible = (el) =>
    el && el.offsetParent !== null && el.getClientRects().length > 0 && !el.disabled;

  function findFields() {
    const pass = [...document.querySelectorAll('input[type="password"]')].find(isVisible);
    if (!pass) return null;
    // Best-effort username: an email/username field before the password field.
    const inputs = [...document.querySelectorAll('input')].filter(isVisible);
    const pIdx = inputs.indexOf(pass);
    let user = null;
    for (let i = pIdx - 1; i >= 0; i--) {
      const t = (inputs[i].type || '').toLowerCase();
      const hint = (inputs[i].name + ' ' + inputs[i].id + ' ' + (inputs[i].autocomplete || '')).toLowerCase();
      if (t === 'email' || t === 'text' || t === 'tel' || /user|email|login|account/.test(hint)) {
        user = inputs[i];
        break;
      }
    }
    return { user, pass };
  }

  function setValue(el, value) {
    if (!el) return;
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    setter ? setter.call(el, value) : (el.value = value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  async function send(msg) {
    return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
  }

  // --- inline button ---------------------------------------------------------
  function ensureButton() {
    if (btn) return btn;
    btn = document.createElement('button');
    btn.textContent = '🔒';
    btn.title = 'Fill with vault-pm';
    Object.assign(btn.style, {
      position: 'absolute', zIndex: 2147483646, width: '24px', height: '24px',
      padding: '0', border: '1px solid #2c3039', borderRadius: '6px', background: '#1e2128',
      color: '#e7e9ee', cursor: 'pointer', font: '13px sans-serif', display: 'none', lineHeight: '22px',
    });
    btn.addEventListener('click', onButtonClick);
    document.body.appendChild(btn);
    return btn;
  }

  function positionButton(target) {
    const b = ensureButton();
    const r = target.getBoundingClientRect();
    b.style.left = window.scrollX + r.right - 28 + 'px';
    b.style.top = window.scrollY + r.top + (r.height - 24) / 2 + 'px';
    b.style.display = 'block';
  }

  function hideButton() {
    if (btn) btn.style.display = 'none';
    closeMenu();
  }

  function closeMenu() {
    if (menu) {
      menu.remove();
      menu = null;
    }
  }

  async function onButtonClick(e) {
    e.preventDefault();
    e.stopPropagation();
    if (!e.isTrusted) return; // ignore synthetic clicks dispatched by page scripts
    const resp = await send({ type: 'pageMatches', host });
    if (!resp?.ok) return;
    const { unlocked, matches } = resp.data;
    if (!unlocked) return toast('vault-pm is locked — open the extension to unlock');
    if (!matches.length) return toast('no saved logins for this site');
    if (matches.length === 1) return fillById(matches[0].id);
    showMenu(matches);
  }

  function showMenu(matches) {
    closeMenu();
    menu = document.createElement('div');
    Object.assign(menu.style, {
      position: 'absolute', zIndex: 2147483647, background: '#1e2128', border: '1px solid #2c3039',
      borderRadius: '8px', padding: '4px', minWidth: '180px', boxShadow: '0 6px 24px rgba(0,0,0,.4)',
      font: '13px sans-serif', color: '#e7e9ee',
    });
    const br = btn.getBoundingClientRect();
    menu.style.left = window.scrollX + br.left - 156 + 'px';
    menu.style.top = window.scrollY + br.bottom + 4 + 'px';
    for (const m of matches) {
      const row = document.createElement('div');
      row.textContent = m.username ? `${m.name} — ${m.username}` : m.name;
      Object.assign(row.style, { padding: '7px 9px', cursor: 'pointer', borderRadius: '6px' });
      row.addEventListener('mouseenter', () => (row.style.background = '#252a34'));
      row.addEventListener('mouseleave', () => (row.style.background = 'transparent'));
      row.addEventListener('click', (ev) => {
        if (!ev.isTrusted) return; // ignore synthetic clicks
        closeMenu();
        fillById(m.id);
      });
      menu.appendChild(row);
    }
    document.body.appendChild(menu);
  }

  async function fillById(id) {
    const resp = await send({ type: 'revealFill', id });
    if (!resp?.ok) return toast(resp?.error || 'could not fill');
    const f = findFields();
    if (f) {
      if (f.user && resp.data.username) setValue(f.user, resp.data.username);
      setValue(f.pass, resp.data.password);
    }
  }

  function toast(text) {
    const t = document.createElement('div');
    t.textContent = text;
    Object.assign(t.style, {
      position: 'fixed', zIndex: 2147483647, bottom: '18px', right: '18px', background: '#1e2128',
      color: '#e7e9ee', border: '1px solid #2c3039', borderRadius: '8px', padding: '10px 14px',
      font: '13px sans-serif', boxShadow: '0 6px 24px rgba(0,0,0,.4)',
    });
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 3000);
  }

  // --- wiring ----------------------------------------------------------------
  function onFocus(e) {
    const f = findFields();
    if (!f) return;
    if (e.target === f.pass || e.target === f.user) positionButton(e.target);
  }

  function trackSubmit() {
    const f = findFields();
    if (!f) return;
    curUser = f.user ? f.user.value : '';
    curPass = f.pass ? f.pass.value : '';
  }

  function onSubmitCapture() {
    trackSubmit();
    if (curPass) {
      send({
        type: 'capture',
        host,
        url: location.origin,
        username: curUser || '',
        password: curPass,
      });
    }
  }

  document.addEventListener('focusin', onFocus, true);
  document.addEventListener('input', (e) => {
    if (e.target && e.target.type === 'password') trackSubmit();
  }, true);
  document.addEventListener('submit', onSubmitCapture, true);
  // Some sites log in via a button click without a real submit event.
  document.addEventListener('click', (e) => {
    const el = e.target.closest?.('button,[type="submit"],input[type="submit"]');
    if (el) setTimeout(onSubmitCapture, 0);
  }, true);
  window.addEventListener('scroll', hideButton, true);

  // Autofill requests coming from the popup ("Autofill" button).
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'fill') {
      const f = findFields();
      if (f) {
        if (f.user && msg.username) setValue(f.user, msg.username);
        setValue(f.pass, msg.password);
      }
    }
  });
})();
