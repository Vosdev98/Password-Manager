// import.test.js — CSV/JSON import parsing (Chrome, Bitwarden, generic, pm JSON).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCsv, importItems } from '../src/import.js';

test('parses quoted CSV fields with commas and escaped quotes', () => {
  const rows = parseCsv('a,b,c\n"x,y","he said ""hi""",z\n');
  assert.deepEqual(rows, [
    ['a', 'b', 'c'],
    ['x,y', 'he said "hi"', 'z'],
  ]);
});

test('imports a Chrome/Edge password CSV', () => {
  const csv =
    'name,url,username,password,note\n' +
    'GitHub,https://github.com/,dj,secret1,\n' +
    'Gmail,https://mail.google.com/,dj@x.com,"pa,ss",work\n';
  const items = importItems(csv);
  assert.equal(items.length, 2);
  assert.deepEqual(items[0], { name: 'GitHub', username: 'dj', password: 'secret1', url: 'https://github.com/' });
  assert.equal(items[1].password, 'pa,ss'); // comma inside quotes preserved
  assert.equal(items[1].notes, 'work');
});

test('imports a Bitwarden CSV (login_uri/login_username/login_password columns)', () => {
  const csv =
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n' +
    ',,login,My Bank,note here,,0,https://bank.example,dj,Str0ng!,JBSWY3DP\n';
  const items = importItems(csv);
  assert.equal(items.length, 1);
  assert.equal(items[0].name, 'My Bank');
  assert.equal(items[0].url, 'https://bank.example');
  assert.equal(items[0].username, 'dj');
  assert.equal(items[0].password, 'Str0ng!');
  assert.equal(items[0].totp, 'JBSWY3DP');
  assert.equal(items[0].notes, 'note here');
});

test('names an entry from its URL host when name is missing', () => {
  const items = importItems('url,username,password\nhttps://www.example.com/login,dj,pw\n');
  assert.equal(items[0].name, 'example.com');
});

test('imports a pm JSON export', () => {
  const json = JSON.stringify({ items: [{ name: 'x', username: 'u', password: 'p', extra: 'ignored' }] });
  const items = importItems(json);
  assert.equal(items.length, 1);
  assert.deepEqual(items[0], { name: 'x', username: 'u', password: 'p', url: undefined, notes: undefined, totp: undefined });
});

test('skips empty rows and rows with nothing useful', () => {
  const items = importItems('name,url,username,password\n\nOnlyName,,,\n');
  assert.equal(items.length, 0); // OnlyName has no url/user/pass
});
