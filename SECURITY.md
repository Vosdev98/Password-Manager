# Security model

vault-pm is a local-first, zero-knowledge password manager. This document states what it protects, how, and its known limits. It reflects an adversarial security review of the full codebase (desktop, Chrome extension, sync, iOS) and the hardening applied afterward.

## Cryptography

- **KDF:** PBKDF2-HMAC-SHA256, 650,000 iterations (default). Chosen for byte-identical availability on Node, WebCrypto, and iOS so one vault works on every device. scrypt is also supported for desktop-only vaults. KDF parameters are **bounds-checked on load** (iteration count, hash, key length, scrypt N/r/p) so an untrusted/imported vault cannot trigger a CPU/RAM denial-of-service on unlock.
- **Cipher:** AES-256-GCM, a fresh random 96-bit IV per encryption (never reused), 128-bit auth tag. Any tampering with the vault is detected and rejected.
- **AAD binding:** each item's ciphertext is authenticated against its item id, and the wrapped DEK against a fixed label — so ciphertexts can't be swapped between items or between the wrap/item roles. The session's expiry is bound into its AEAD tag, so it can't be edited to extend a captured session.
- **Envelope encryption:** the master password derives a *master key* that only wraps a random 256-bit *data-encryption key (DEK)*. The DEK encrypts items. Changing the master password re-wraps the DEK; it never re-encrypts your data. Master keys are zeroized after use.
- **Randomness:** all keys, salts, IVs, and generated passwords use the platform CSPRNG (`crypto.randomBytes` / `getRandomValues` / `SecRandom`); password generation uses unbiased sampling. No `Math.random` anywhere.

## What is protected

- The vault file leaks only item **count** and **timestamps** — names, usernames, URLs, passwords, notes, and TOTP are all encrypted.
- The vault file is safe to sync/back up: it is useless without your master password.
- **Master password is never stored** and is unrecoverable by design — back up your vault.

## Component hardening

**CLI / session:** the unlock session stores the DEK re-wrapped under a random token you hold (in `$PM_SESSION`); `session.json` alone is useless. Session expiry is cryptographically bound (tamper-evident). The vault directory is locked to your user (Windows ACL / POSIX 0600).

**Local web UI (`pm serve`):** binds to loopback only (`127.0.0.1` + `::1`), never an off-machine interface; a per-run 192-bit token (compared in constant time) gates every `/api` call (CSRF defense); the `Host` header is checked against loopback (DNS-rebinding defense); no CORS headers; a strict CSP with a per-response script **nonce**, plus `frame-ancestors 'none'` / `X-Frame-Options: DENY` (clickjacking defense); secret responses are `no-store`. The page builds DOM with `textContent`, never `innerHTML`, for stored values (XSS defense). It starts **locked** and unlocks in the browser: the master password is accepted only over loopback, only from the token-bearing page, and failed attempts are throttled (on top of the already-costly KDF). The DEK lives only in the server process's memory and auto-locks after inactivity.

**Chrome extension:** the unlocked key lives only in `chrome.storage.session` (memory), never on disk, and auto-locks after inactivity. Privileged actions (unlock, list, export/import, sync) are reachable **only from the extension's own pages**, not from content scripts; autofill endpoints derive the requesting host from the **verified sender origin** (not a spoofable message field) and re-check it before releasing a credential. Autofill controls ignore **synthetic (page-scripted) clicks** — only a real user gesture fills. Host matching requires an exact host or a subdomain of a *registrable* domain and refuses shared public-suffix hosts (e.g. a stored `github.io` never fills on `attacker.github.io`) and lookalikes (`evil-github.com`). Content scripts run in the **top frame only** (no cross-origin iframe fill). Captured logins are only handled while unlocked.

**Sync (`pm sync-server`):** binds to the Tailscale interface (100.64.0.0/10) + `127.0.0.1`, never `0.0.0.0` unless forced; a pre-shared bearer token is compared in constant time; request bodies are capped (413 over the limit). Tailscale itself encrypts and authenticates every connection (WireGuard + device identity), and the payload is encrypted — protected twice over in transit. The merge **never adopts a peer's key material** (see below) and enforces vault lineage; an empty hub refuses to be seeded by a peer.

## Known limitations (accepted for a single-user, trusted-device model)

- **Sync uses last-write-wins per item on wall-clock time.** Simultaneous edits to the *same* item keep the newer timestamp (the older edit is lost); a badly clock-skewed device could resurrect or drop items. Different items always both survive. This is inherent to LWW and acceptable for one user's own devices.
- **A master-password change does not propagate over sync** (key material is intentionally local — see [docs/SYNC.md](docs/SYNC.md)). Re-bootstrap other devices to change it there.
- **Not protected against** malware running as you with the vault unlocked, a keylogger capturing your master password, or someone with your live session token before it expires. Lock when you step away.
- **Plaintext export** (`pm export`) writes all passwords unencrypted by design (for backup/migration) — it warns, requires `--yes`, and you should delete the file securely afterward.

## Reporting

This is a personal open-source project. If you find an issue, open an issue or note it in the repo.

## Keeping vaults out of git

The vault lives in `~/.pm`, outside this repo. As a second line of defence, `.gitignore` blocks exports and vault copies, and the hooks in `.githooks/` refuse to commit or push files whose name or contents look like a vault, a password export or a sync token. Turn the hooks on once per clone:

```
git config core.hooksPath .githooks
```
