// import.js — parse exported password files into vault item payloads.
// Understands Chrome/Edge CSV, Bitwarden CSV, generic CSV, and pm JSON exports.
// Pure parsing — no crypto, no filesystem.

// Minimal RFC-4180 CSV parser: handles quoted fields, escaped quotes (""),
// and commas/newlines inside quotes.
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else inQuotes = false;
      } else field += c;
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\r') {
      // ignore; \n ends the row
    } else if (c === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  if (field.length || row.length) {
    row.push(field);
    rows.push(row);
  }
  // Drop fully-empty rows.
  return rows.filter((r) => r.some((v) => v !== ''));
}

function hostFromUrl(u) {
  if (!u) return '';
  try {
    return new URL(u.includes('://') ? u : 'https://' + u).hostname.replace(/^www\./, '');
  } catch {
    return u;
  }
}

// Map parsed CSV rows to item payloads by matching common header names.
export function csvToItems(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) return [];
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = (...names) => {
    for (const n of names) {
      const i = header.indexOf(n);
      if (i >= 0) return i;
    }
    return -1;
  };
  const iName = col('name', 'title', 'account', 'item name');
  const iUrl = col('url', 'login_uri', 'website', 'uri', 'web site');
  const iUser = col('username', 'login_username', 'user', 'email', 'login name');
  const iPass = col('password', 'login_password', 'pass');
  const iNote = col('note', 'notes');
  const iTotp = col('totp', 'login_totp', 'otpauth', 'two-factor');

  const items = [];
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const get = (i) => (i >= 0 && i < row.length ? String(row[i]).trim() : '');
    const item = { name: get(iName) || hostFromUrl(get(iUrl)) || 'imported' };
    if (get(iUser)) item.username = get(iUser);
    if (get(iPass)) item.password = get(iPass);
    if (get(iUrl)) item.url = get(iUrl);
    if (get(iNote)) item.notes = get(iNote);
    if (get(iTotp)) item.totp = get(iTotp);
    // Skip rows with nothing useful.
    if (item.username || item.password || item.url) items.push(item);
  }
  return items;
}

// Parse any supported format from raw text. `format` may be 'csv' | 'json' |
// undefined (auto-detected from the leading character).
export function importItems(text, format) {
  const t = (text || '').replace(/^﻿/, '').trim(); // strip BOM
  if (!t) return [];
  const isJson = format === 'json' || (format == null && (t[0] === '{' || t[0] === '['));
  if (isJson) {
    const data = JSON.parse(t);
    const list = Array.isArray(data) ? data : data.items;
    if (!Array.isArray(list)) throw new Error('JSON has no "items" array');
    return list
      .filter((i) => i && i.name)
      .map((i) => ({
        name: i.name,
        username: i.username,
        password: i.password,
        url: i.url,
        notes: i.notes,
        totp: i.totp,
      }));
  }
  return csvToItems(t);
}
