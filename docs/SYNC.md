# Sync design — over Tailscale

> **Status: implemented.** `pm sync-server` / `pm sync` (see `src/sync-server.js`, `src/sync.js`), the Chrome extension **Sync** button, and the iOS `SyncClient` all speak this protocol. Format v2 (tombstones + `vaultId` lineage + `keyUpdatedAt`) is live. This document remains the design reference.

Goal: keep the same vault on Windows, Chrome, Mac, and iPhone, with **no cloud and no third party**, using the Tailscale network you already run.

## The key insight

The vault is **zero-knowledge encrypted**, and each item stores its `id` and `updatedAt` **in plaintext** (only the secret payload is encrypted). That means devices can merge vaults **by comparing `id` + `updatedAt` on the ciphertext** — no device ever needs to decrypt anything to sync, and the sync transport never sees the DEK or master password.

So syncing is just: exchange encrypted vaults over Tailscale, then keep the newest version of each item.

## Chrome extension on the same PC (no Tailscale, no terminal)

In Vault PM choose **Connect browser**, copy the code, then in the extension choose **Connect to desktop app** and paste it. The extension takes a copy of the desktop vault (still encrypted) and unlocks with the same master password.

- The desktop app hosts the sync hub on `127.0.0.1:8720` only, and only after you have used Connect browser once.
- The extension syncs on unlock, after every change, when the popup opens, and once a minute while unlocked. With the desktop app closed it works from its own copy and catches up later.
- A browser vault that already holds logins is never replaced.

## One-time bootstrap (do this first)

All devices must share the **same vault lineage** — the same DEK, salt, and `wrappedKey`. If two devices each run `pm init`, they get *different* random DEKs and their encrypted items are mutually undecryptable.

1. `pm init` on exactly **one** device (say Windows). Choose your master password.
2. On every other device, **import that vault** instead of `init`:
   - Desktop/Mac: copy `vault.json` to `~/.pm/vault.json` (or `pm import-vault <file>` once implemented).
   - Chrome extension: use its **Import vault** action (calls the existing `importVault` message).
   - iOS: same, during first-run setup.
3. Each device now unlocks the shared vault with the same master password. From here, sync only exchanges **items**, never the keys (which are identical everywhere).

## Key material is never synced (security decision)

Sync merges **items and tombstones only** — it never adopts a peer's `kdf`/`wrappedKey`. A master-password change re-wraps the *same* DEK, so items always decrypt regardless of which device's `wrappedKey` you hold; syncing key material would let one malicious, buggy, or clock-skewed peer replace it and lock every device out of its own vault (an availability attack). Both the merge (`src/sync.js`) and each client keep their **local** key material.

**Consequence:** after you run `pm passwd` on one device, that new master password is **not** pushed to your other devices by sync. To change it everywhere, re-bootstrap the others (copy the new `vault.json`, or re-import). This is the safe trade-off; it makes "one bad peer bricks everything" impossible.

## Format additions needed

Add tombstones so deletions propagate (right now a delete just drops the item, so a peer would resurrect it on merge):

```jsonc
{
  "version": 2,
  "kdf": { ... }, "wrappedKey": { ... },
  "items": [ { "id", "updatedAt", "enc": {...} } ],
  "tombstones": { "<id>": "2026-07-22T18:04:00Z" }   // id -> deletion time
}
```

`removeItem` records `tombstones[id] = now` instead of silently dropping (keep the item out of `items`). Bump the vault `version` to 2 and have loaders tolerate a missing `tombstones` (treat as `{}`).

## Merge algorithm (pure, no decryption)

```
mergeVaults(local, remote):
  assert local.wrappedKey == remote.wrappedKey   # same lineage; refuse otherwise
  byId = {}
  for it in local.items + remote.items:
      keep the copy with the newer updatedAt
  tombs = union(local.tombstones, remote.tombstones) keeping the newer time per id
  # a tombstone deletes an item only if the tombstone is newer than the item
  items = [ it for it in byId.values() if not (tombs[it.id] and tombs[it.id] >= it.updatedAt) ]
  return { ...local, items, tombstones: tombs, updatedAt: max(local, remote) }
```

Last-write-wins is per **item**, so simultaneous edits to *different* items both survive. Simultaneous edits to the *same* item keep the newer timestamp (the older edit is lost — acceptable for a single user; a later version could merge per field). Implement this as `src/sync.js` with unit tests before wiring any transport.

## Transport: `pm sync-server` + `pm sync` over Tailscale

Run a tiny sync server on your always-on machine (the Windows box):

```
pm sync-server [--port 8720]
```

- Binds to the **Tailscale interface only** (the `100.x.y.z` address / MagicDNS name), never `0.0.0.0`.
- Endpoints (all carry a pre-shared **sync token**, separate from the master password, in an `Authorization: Bearer` header — defense in depth on top of Tailscale's WireGuard encryption + device identity):
  - `GET /vault` → returns the current **encrypted** vault JSON.
  - `POST /vault` → body is a peer's encrypted vault; server merges it in and persists.

Other devices:

```
pm sync            # pull remote, merge locally, push the merged result back
```

Because Tailscale already encrypts and authenticates every connection between your devices, and the payload is itself encrypted, the vault is protected in transit twice over. Lock the endpoint to your tailnet with a Tailscale ACL (e.g. only your own devices/tag can reach port 8720).

### Chrome / iOS clients

The extension and the iOS app do the same `GET /vault` + merge + `POST /vault`, reaching the server by its MagicDNS name (e.g. `http://windows-box.tailnet-name.ts.net:8720`). The extension already has `exportVault` / `importVault` messages; add a merge step client-side or let the server do the merge (server merge is simplest — clients just push their vault and pull the merged one).

## Zero-code alternative (good enough to start)

If you want sync **today** without building the server: put `~/.pm/vault.json` in a folder synced by **Syncthing** (which runs great over Tailscale) or share it via **Taildrive**. Because the file is encrypted, this is safe. Caveat: it's **whole-file** last-writer-wins — if you edit the vault on two devices while one is offline, the later save wins and the other device's changes to that file are lost. The `pm sync` item-level merge above avoids that; the synced-folder approach is the quick start.

## Recommended build order

1. Add `tombstones` + bump to version 2; update `removeItem` in both `src/vault.js` and `extension/lib/vault.js`.
2. Implement `src/sync.js` `mergeVaults()` + tests (same-lineage guard, LWW, tombstone-beats-older-item, tombstone-loses-to-newer-edit).
3. Add `pm sync-server` and `pm sync` bound to the Tailscale address, with a sync token in `~/.pm/config`.
4. Add **Sync** to the extension popup pointing at the MagicDNS URL.
5. Later: iOS client + AutoFill extension using the same endpoints.
