// sync.test.js — the vault merge (last-write-wins per item, tombstones, lineage).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeVaults } from '../src/sync.js';

const T1 = '2026-01-01T00:00:00.000Z';
const T2 = '2026-02-01T00:00:00.000Z';
const T3 = '2026-03-01T00:00:00.000Z';

const vault = (over = {}) => ({
  version: 2,
  vaultId: 'vid-1',
  createdAt: T1,
  updatedAt: T1,
  keyUpdatedAt: T1,
  kdf: { salt: 'S' },
  wrappedKey: { ct: 'LOCAL' },
  items: [],
  tombstones: {},
  ...over,
});
const item = (id, updatedAt, ct = 'x') => ({ id, createdAt: T1, updatedAt, enc: { ct } });

test('refuses to merge different vault lineages', () => {
  assert.throws(() => mergeVaults(vault(), vault({ vaultId: 'other' })), /different vault lineage/);
});

test('refuses when a vaultId is missing', () => {
  assert.throws(() => mergeVaults(vault({ vaultId: undefined }), vault()), /missing its vaultId/);
});

test('last edit wins per item', () => {
  const local = vault({ items: [item('a', T1, 'OLD')] });
  const remote = vault({ items: [item('a', T2, 'NEW')] });
  const m = mergeVaults(local, remote);
  assert.equal(m.items.length, 1);
  assert.equal(m.items[0].enc.ct, 'NEW');
});

test('items unique to each side both survive', () => {
  const m = mergeVaults(vault({ items: [item('a', T1)] }), vault({ items: [item('b', T1)] }));
  assert.deepEqual(m.items.map((i) => i.id).sort(), ['a', 'b']);
});

test('a newer tombstone deletes an item', () => {
  const local = vault({ items: [item('a', T1)] });
  const remote = vault({ tombstones: { a: T2 } });
  const m = mergeVaults(local, remote);
  assert.equal(m.items.length, 0);
  assert.ok(m.tombstones.a);
});

test('a re-add newer than the tombstone wins (item resurrected, tombstone cleared)', () => {
  const local = vault({ tombstones: { a: T1 } });
  const remote = vault({ items: [item('a', T2, 'BACK')] });
  const m = mergeVaults(local, remote);
  assert.equal(m.items.length, 1);
  assert.equal(m.items[0].enc.ct, 'BACK');
  assert.equal(m.tombstones.a, undefined);
});

test('merge NEVER adopts a peer key material — a bad peer cannot brick the vault (H1)', () => {
  const local = vault({ keyUpdatedAt: T1, wrappedKey: { ct: 'LOCALKEY' }, kdf: { salt: 'LOCAL' } });
  // A malicious peer sends a far-future keyUpdatedAt with foreign key material.
  const evil = vault({ keyUpdatedAt: T3, wrappedKey: { ct: 'EVILKEY' }, kdf: { salt: 'EVIL' } });
  const m = mergeVaults(local, evil);
  assert.equal(m.wrappedKey.ct, 'LOCALKEY', 'must keep local wrappedKey');
  assert.equal(m.kdf.salt, 'LOCAL', 'must keep local kdf');
  assert.equal(m.keyUpdatedAt, T1, 'must keep local keyUpdatedAt');
});

test('merge is symmetric on item content (order independent)', () => {
  const a = vault({ items: [item('a', T2, 'A2')], tombstones: { b: T1 } });
  const b = vault({ items: [item('a', T1, 'A1'), item('b', T2, 'B2')] });
  const m1 = mergeVaults(a, b);
  const m2 = mergeVaults(b, a);
  const norm = (m) => m.items.map((i) => `${i.id}:${i.enc.ct}`).sort();
  assert.deepEqual(norm(m1), norm(m2));
  assert.deepEqual(norm(m1), ['a:A2', 'b:B2']); // newest of each, b resurrected (T2 > tomb T1)
});
