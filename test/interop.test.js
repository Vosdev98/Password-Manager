// interop.test.js — proves the desktop (node:crypto) and extension (WebCrypto)
// implementations produce a byte-for-byte compatible vault format, so ONE
// encrypted vault can move between Windows, Chrome, and iOS unchanged. This is
// the foundation that makes cross-device sync possible.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as D from '../src/crypto.js'; // desktop: node:crypto
import * as X from '../extension/lib/crypto.js'; // extension: WebCrypto (global in Node 20+)

const WRAP_AAD = 'pm:wrapped-dek:v1';
const PW = 'shared master password';
const KDF = { algo: 'pbkdf2', iterations: 650000, hash: 'sha256', keylen: 32 };

test('desktop and extension derive the same master key', async () => {
  const salt = D.generateSalt(16);
  const kd = D.deriveMasterKey(PW, salt, KDF); // Buffer
  const kx = await X.deriveMasterKey(PW, new Uint8Array(salt), KDF); // Uint8Array
  assert.deepEqual([...kx], [...kd]);
});

test('desktop-wrapped DEK unwraps in the browser; items cross both ways', async () => {
  const salt = D.generateSalt(16);
  const masterKey = D.deriveMasterKey(PW, salt, KDF);
  const dek = D.generateDek();

  // Desktop wraps the DEK; extension unwraps it.
  const wrapped = D.encrypt(masterKey, dek, WRAP_AAD);
  const dekX = await X.decrypt(
    await X.deriveMasterKey(PW, new Uint8Array(salt), KDF),
    { iv: new Uint8Array(wrapped.iv), ct: new Uint8Array(wrapped.ct), tag: new Uint8Array(wrapped.tag) },
    WRAP_AAD
  );
  assert.deepEqual([...dekX], [...dek]);

  const id = 'item-123';
  const secret = JSON.stringify({ name: 'github', password: 'p@ss' });

  // Desktop encrypts an item -> extension decrypts it.
  const encD = D.encrypt(dek, secret, id);
  const ptX = await X.decrypt(
    new Uint8Array(dek),
    { iv: new Uint8Array(encD.iv), ct: new Uint8Array(encD.ct), tag: new Uint8Array(encD.tag) },
    id
  );
  assert.equal(new TextDecoder().decode(ptX), secret);

  // Extension encrypts an item -> desktop decrypts it.
  const encX = await X.encrypt(new Uint8Array(dek), new TextEncoder().encode('from-browser'), id);
  const ptD = D.decrypt(
    dek,
    { iv: Buffer.from(encX.iv), ct: Buffer.from(encX.ct), tag: Buffer.from(encX.tag) },
    id
  );
  assert.equal(ptD.toString('utf8'), 'from-browser');
});

test('wrong AAD (item id) is rejected across implementations', async () => {
  const dek = D.generateDek();
  const encD = D.encrypt(dek, 'x', 'id-A');
  await assert.rejects(
    X.decrypt(
      new Uint8Array(dek),
      { iv: new Uint8Array(encD.iv), ct: new Uint8Array(encD.ct), tag: new Uint8Array(encD.tag) },
      'id-B'
    )
  );
});
