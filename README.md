# vault-pm

A local-first, **zero-knowledge**, **zero-dependency** password manager — an open-source alternative to Bitwarden that you fully own. It runs offline, encrypts everything with strong modern crypto, and comes in three parts that share **one encrypted vault format**:

| Component | What it is | Status |
|---|---|---|
| **Desktop app** (Vault PM) | Installable Windows app — double-click an icon, no terminal | ✅ Done — see [Install the desktop app](#install-the-desktop-app-windows) |
| **CLI** (`pm`) | Terminal password manager for Windows/macOS/Linux | ✅ Done |
| **Web UI** (`pm serve`) | Local browser interface, like the Bitwarden web vault | ✅ Done |
| **Chrome extension** | Replaces Chrome's built-in manager: autofill + save | ✅ Done |
| **Sync over Tailscale** | Keep every device's vault in sync | ✅ Done — `pm sync-server` / `pm sync` |
| **iOS app** | System-wide AutoFill on iPhone | ✅ Source complete in [`ios/`](ios/README.md) — build on the Mac |

Because all parts use the **same vault format** (proven byte-for-byte compatible by the test suite), a vault created on Windows unlocks in Chrome and — once sync is wired — on your phone.

---

## Security model

- **Zero-knowledge.** Your master password is never stored and never leaves your machine. It can **not** be recovered — if you lose it, the vault is unrecoverable by design. Write it down somewhere safe (offline).
- **Key derivation:** PBKDF2-HMAC-SHA256, 650,000 iterations. Chosen because it's available identically in Node, the browser (WebCrypto), and iOS, so one vault works everywhere. (scrypt is also supported for desktop-only vaults.)
- **Encryption:** AES-256-GCM (authenticated) — any tampering with the vault file is detected and rejected, not silently accepted.
- **Envelope encryption:** the master password derives a *master key* that only wraps a random *data-encryption key (DEK)*. The DEK encrypts your items. Changing your master password re-wraps one key instead of re-encrypting everything.
- **Everything is encrypted** — item names, usernames, URLs, notes, TOTP. The vault file leaks only the number of items and their timestamps.
- **No third-party dependencies** in the crypto core. Smaller attack surface, fully auditable, and nothing to pull from npm.
- **Session model:** you unlock once with your master password; that produces a short-lived *session token*. Commands (and an AI agent helping you build) use the token — never the master password — until it expires or you `pm lock`.

**What it does *not* protect against:** malware already running as you with the vault unlocked, a keylogger capturing your master password, or someone with your live session token before it expires. Lock when you step away.

The full threat model, per-component hardening (from an adversarial security review), and accepted limitations are in **[SECURITY.md](SECURITY.md)**.

---

## Install the desktop app (Windows)

Double-click **`install\Install Vault PM.bat`**. No administrator rights, no terminal.

That gives you a normal Windows app: a Start Menu entry and desktop icon, its own
window (no browser, no address bar, no tabs), and an entry in Add/Remove Programs.
Launch it and it walks you through creating your vault on first run.

**What gets installed** — everything under `%LOCALAPPDATA%\Programs\Vault PM`, about
89 MB, nothing outside your user profile:

| | |
|---|---|
| `VaultPM.exe` | the native window (C#/WinForms hosting a WebView2 view) |
| `app\` | the vault program — the same `src/` the CLI runs |
| `runtime\node.exe` | a private copy of Node, so the app survives Node being upgraded or removed |
| `*.dll` | Microsoft's signed WebView2 assemblies |

**How it runs.** The app starts `pm serve` on a loopback port with no console window,
inside a Win32 Job Object so the server can never outlive the window — closing the app
(or killing it) takes the server down with it, rather than leaving an unlocked key in
memory. The window is pinned to that one loopback origin: it will not follow a link,
open a popup, or render any other page, and Edge's own password-saving and autofill are
switched off inside it.

**Your vault is separate from the install.** It lives at `%USERPROFILE%\.pm\vault.json`
and the uninstaller never touches it — uninstalling removes the app and leaves your
passwords where they are.

To rebuild the app from source: `powershell -File desktop\build.ps1` (fetches the
WebView2 assemblies from nuget.org against a pinned version and published hash, verifies
their Microsoft signature, then compiles with the C# compiler that ships with Windows —
there is no SDK to install). To remove it: Add/Remove Programs, or run
`install\Uninstall.ps1`.

---

## Quick start (Windows)

From this folder (`C:\Users\User\Desktop\Password Manager`):

```bash
node src/cli.js init
```

That creates your encrypted vault at `%USERPROFILE%\.pm\vault.json`. Then unlock and start a session:

```bash
node src/cli.js unlock
```

It prints a session token and the exact line to set it, e.g. in PowerShell:

```powershell
$env:PM_SESSION = "<the-token-it-printed>"
```

Now use it (a `pm.cmd` launcher is included, so `.\pm` works in this folder):

```bash
node src/cli.js add
```

```bash
node src/cli.js list
```

```bash
node src/cli.js get github
```

To install `pm` globally so you can run it from anywhere:

```bash
npm link
```

---

## How an AI agent (Claude) uses it while building

When Claude needs a login for a site that has no API/CLI, you unlock once and export the token; Claude reads only the specific credential it needs and never sees your master password:

```bash
node src/cli.js unlock --quiet
```

Set the printed token as `PM_SESSION`, then Claude runs:

```bash
node src/cli.js get some-service --field password
```

`--field password` prints just the value (scriptable). When you're done: `node src/cli.js lock`.

---

## Web UI

```bash
node src/cli.js serve
```

Opens a local interface at `http://localhost:8710` (loopback only — binds both `127.0.0.1` and `::1` — CSRF-, clickjacking-, and DNS-rebinding-protected). It **starts locked and you unlock in the browser** with your master password (no terminal prompt), so it can be launched headlessly. Then: browse, add/edit/delete, reveal/copy, generate, and **Import** — the Bitwarden-web-vault experience, fully local. Auto-locks after inactivity; `Ctrl-C` stops it. (If `$PM_SESSION` is set, it starts already unlocked.)

### Launch it from DJ HQ

It's registered in DJ HQ's launcher (`applauncher.py`, id `pm`, port 8710). **Restart DJ HQ once** (its registry loads at startup) so the card appears, then: **Apps tab → "Password Manager (vault-pm)" → Launch** → HQ opens `http://localhost:8710` in a new tab → unlock → **Import passwords**. Or launch by id via the `dj-hq` MCP / the Apps API.

### Importing your passwords

In the web UI click **⇪ Import passwords**, then paste or choose a file:
- **Chrome/Edge:** `chrome://password-manager/settings` → *Export passwords* → save the CSV → select it.
- **Bitwarden:** export as `.csv` → select it.
- **vault-pm:** a `pm export` JSON works too.

Or from the CLI:

```bash
node src/cli.js import path/to/passwords.csv
```

---

## Chrome extension (replace Chrome's password manager)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top-right).
3. Click **Load unpacked** and select the **`extension`** folder in this project.
4. Pin **vault-pm**, click it, and **create a master password** for the browser vault (or, once sync is set up, it will share your desktop vault).

Then turn off Chrome's own offer to save passwords: `chrome://settings/passwords` → turn off *Offer to save passwords* and *Auto Sign-in*.

**What it does**
- **Inline autofill:** a small 🔒 button appears on login fields; click it to fill a stored credential for that site.
- **Save on login:** when you sign in with a new/changed password, the extension offers to save it.
- **Generate** strong passwords, and **Audit** to flag reused/weak ones — right in the popup.
- The vault is encrypted in `chrome.storage.local`; the unlocked key lives only in memory (`chrome.storage.session`) and auto-locks after 15 minutes.

---

## Rotating your reused passwords

You mentioned reusing one password across many sites. Here's the workflow:

1. Add your existing logins (import or add them as you sign in — the extension will offer to save each).
2. See what's risky:

   ```bash
   node src/cli.js audit
   ```

   It lists every **reused** password and every **weak** one, worst first.
3. For each flagged site, generate and store a new strong password:

   ```bash
   node src/cli.js edit <site> --generate --length 20
   ```
4. Change it on the actual website (Claude can't type into live login forms for you, but the Chrome extension autofills the new value to make it fast), then re-run `audit` until it's all green.

---

## Sync across your devices (Tailscale)

Your encrypted vault is a single file that's safe to move around — it's useless without your master password. Sync runs over your existing Tailscale network with **item-level, timestamp-based merging** on ciphertext (no cloud, no third party). Because each item's `id` and `updatedAt` are plaintext, devices merge without ever decrypting — the sync transport never sees your key.

**One-time bootstrap** (all devices must share one vault lineage): run `pm init` on **one** device, then copy that `vault.json` to the others (or, on the Chrome extension / iOS app, use their import/sync). Devices that each ran `init` separately have different keys and can't merge.

**On the always-on machine (the hub):**

```bash
node src/cli.js sync-server
```

It binds to your Tailscale address (100.x) + `127.0.0.1`, and prints the URL and a sync token.

**On each other device:**

```bash
node src/cli.js sync-config --url http://<tailscale-ip>:8720 --token <token>
```

```bash
node src/cli.js sync
```

`sync` pushes, pulls, and merges in one step. Deletions propagate (via tombstones), and a vault from a different lineage or a wrong token is rejected. Full design notes: **[docs/SYNC.md](docs/SYNC.md)**.

## iOS (build on the Mac)

A complete iPhone app + **AutoFill Credential Provider** extension is in **[`ios/`](ios/README.md)** — Swift, using the same vault format (PBKDF2 + AES-GCM are native via CommonCrypto/CryptoKit). Open it in Xcode on your Mac, follow [ios/README.md](ios/README.md) to wire the App Group + AutoFill capability, build to your iPhone, then sync your vault in over Tailscale. This is the one target that must be compiled on the Mac.

---

## Command reference

```
pm init                      create a new vault
pm unlock [--ttl SECONDS]    start a session; prints a token for $PM_SESSION
pm lock                      end the session
pm status                    vault path, lock state, item count
pm add [--generate]          add a credential (flags: --name --username --password --url --notes --totp)
pm get <name> [--field F]    show a credential (--field password prints it raw; --reveal; --copy; --json)
pm list [--json]             list item names
pm edit <name> ...           change fields (--password ... --clear notes,url --generate)
pm rm <name> [--yes]         delete a credential
pm audit [--json]            flag reused & weak passwords
pm generate [--length N]     random password (--passphrase --words N; --no-symbols; --copy)
pm passwd                    change the master password
pm export --out F --yes      dump the vault to PLAINTEXT json (backup/migration)
pm import <F>                import items from a pm export
pm serve [--port N]          local web UI on http://127.0.0.1:N
pm sync-server [--port N]    run the sync hub over Tailscale (prints a token)
pm sync-config --url U --token T   point this device at the hub
pm sync                      push + pull + merge with the hub
```

**Environment**

```
PM_HOME          vault directory (default ~/.pm)
PM_VAULT         explicit vault file path (keep a work + personal vault)
PM_SESSION       active session token
PM_SESSION_TTL   default unlock lifetime in seconds (default 900)
```

## Project layout

```
src/            desktop core + CLI (Node, node:crypto, zero deps)
  crypto.js       KDF + AES-256-GCM + CSPRNG
  vault.js        envelope keys + encrypted item CRUD
  session.js      unlock -> session token model
  generator.js    password / passphrase generation + strength
  cli.js          command-line interface
  server.js       local web UI
  sync.js         pure vault merge (LWW + tombstones + lineage)
  sync-server.js  Tailscale sync hub + client
extension/      Chrome MV3 extension (WebCrypto, same vault format)
  lib/            crypto.js, vault.js, generator.js
  background.js    service worker (holds the key in-memory, autofill broker, sync)
  content.js       inline autofill + save-on-submit
  popup.{html,css,js}
ios/            iPhone app + AutoFill extension (Swift; build on the Mac)
  Shared/          crypto, vault model + merge, store, sync, generator
  App/ AutoFill/
test/           crypto, vault, session, generator, sync, and cross-implementation interop tests
docs/SYNC.md    Tailscale sync design
```

## Tests

```bash
npm test
```

Covers the crypto core (round-trip, tamper/AAD rejection, KDF), the vault envelope, the session model, the generator, and — importantly — **interop**: the desktop (`node:crypto`) and extension (WebCrypto) implementations are verified to produce a byte-for-byte compatible vault, and a desktop-created vault is unlocked through the extension code path.

## License

MIT — see [LICENSE](LICENSE).

> ⚠️ Back up your vault file (`%USERPROFILE%\.pm\vault.json`) somewhere safe. There is no password reset; if you lose both the vault and your master password, the data is gone. That's the tradeoff for true zero-knowledge encryption.
