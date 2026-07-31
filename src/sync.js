// sync.js — pure vault merge. No I/O, no decryption. Because every item carries
// its `id` and `updatedAt` in plaintext, two devices can reconcile their vaults
// by comparing ciphertext alone — the merge never needs the DEK or master key.
//
// Rules:
//   * Lineage guard: both vaults must share the same `vaultId`, or we refuse
//     (prevents a foreign/wrong vault from clobbering yours).
//   * Key material (kdf, wrappedKey): NEVER adopted from the peer. A password
//     change re-wraps the SAME DEK, so items always decrypt regardless of which
//     device's wrappedKey we hold — and adopting a peer's key material would let
//     one malicious/buggy/clock-skewed peer replace it and lock every device out
//     of its own vault (a pure availability attack). So the merge keeps the
//     LOCAL side's key material. A master-password change therefore does not
//     propagate over sync; re-bootstrap the other devices to change it there.
//   * Items: union by id, keep the newer `updatedAt` (last-write-wins per item).
//   * Tombstones: union, newer time per id. A tombstone deletes an item only if
//     it is newer than that item's last edit; a re-add after a delete wins.

const t = (iso) => (iso ? Date.parse(iso) : 0);

export function mergeVaults(local, remote) {
  if (!local || !remote) throw new Error('mergeVaults: both vaults are required');
  if (!local.vaultId || !remote.vaultId)
    throw new Error('mergeVaults: a vault is missing its vaultId (save it once to assign one)');
  if (local.vaultId !== remote.vaultId)
    throw new Error('refusing to merge: different vault lineage (vaultId mismatch)');

  // Union items by id, newest edit wins.
  const byId = new Map();
  for (const it of [...(local.items || []), ...(remote.items || [])]) {
    const cur = byId.get(it.id);
    if (!cur || t(it.updatedAt) > t(cur.updatedAt)) byId.set(it.id, it);
  }

  // Union tombstones, newest deletion time per id.
  const tombs = {};
  for (const src of [local.tombstones || {}, remote.tombstones || {}]) {
    for (const [id, when] of Object.entries(src)) {
      if (!tombs[id] || t(when) > t(tombs[id])) tombs[id] = when;
    }
  }

  // Apply tombstones: a delete only wins if it's newer than the surviving edit.
  const items = [];
  for (const it of byId.values()) {
    const deletedAt = tombs[it.id];
    if (deletedAt && t(deletedAt) >= t(it.updatedAt)) continue; // deleted after last edit
    if (deletedAt) delete tombs[it.id]; // re-added after delete: drop the stale tombstone
    items.push(it);
  }
  items.sort((a, b) => t(a.createdAt) - t(b.createdAt));

  return {
    version: Math.max(local.version || 2, remote.version || 2),
    vaultId: local.vaultId,
    createdAt:
      t(local.createdAt) && t(remote.createdAt)
        ? new Date(Math.min(t(local.createdAt), t(remote.createdAt))).toISOString()
        : local.createdAt || remote.createdAt,
    updatedAt: new Date(Math.max(t(local.updatedAt), t(remote.updatedAt), Date.now())).toISOString(),
    // Key material is intentionally taken from LOCAL only — never the peer.
    keyUpdatedAt: local.keyUpdatedAt,
    kdf: local.kdf,
    wrappedKey: local.wrappedKey,
    items,
    tombstones: tombs,
  };
}

/** Quick stats describing what a merge changed, for CLI/UX output. */
export function mergeSummary(before, after) {
  return {
    itemsBefore: (before.items || []).length,
    itemsAfter: (after.items || []).length,
    tombstones: Object.keys(after.tombstones || {}).length,
  };
}
