# vault-pm — iOS app + AutoFill

Complete Swift source for the iPhone app and its system-wide AutoFill extension. It reuses the **same encrypted vault format** as the desktop app and Chrome extension, so a vault synced from your Windows hub over Tailscale unlocks here unchanged.

> ⚠️ This source is written to compile on a Mac with Xcode. It was authored on the Windows machine and has **not** been built/run on a device yet — that's the one step that requires the Mac. The crypto and vault logic mirror the desktop/extension code that *is* fully tested (including cross-implementation interop), so the format is correct; treat the build + on-device test as the remaining task.

## What's here

```
ios/
  Shared/              added to BOTH targets (app + AutoFill extension)
    VaultCrypto.swift      PBKDF2 (CommonCrypto) + AES-256-GCM (CryptoKit)
    VaultModel.swift       vault format, item CRUD, merge (port of src/sync.js)
    VaultStore.swift       App Group persistence + Keychain session
    SyncClient.swift       POST /vault to the Tailscale hub
    PasswordGenerator.swift
  App/                 the main app target
    VaultPMApp.swift, ContentView.swift
  AutoFill/            the AutoFill Credential Provider extension target
    CredentialProviderViewController.swift
```

## Build steps (on the Mac)

1. **New project:** Xcode → *App* → name `VaultPM`, interface **SwiftUI**, min iOS **16**.
2. **Add the AutoFill target:** File → New → Target → **AutoFill Credential Provider Extension** (name e.g. `VaultPMAutoFill`). Xcode wires the `Info.plist` `NSExtension` point for you.
3. **App Group** (lets the app and extension share the vault): on **both** targets → Signing & Capabilities → **+ App Groups** → add `group.com.vaultpm.shared`. If you use a different id, update `VaultStore.appGroup`.
4. **Keychain Sharing** (shares the unlocked session key): on **both** targets → **+ Keychain Sharing** → group `com.vaultpm.shared`. Update `VaultStore.keychainAccessGroup` if different. (iOS prefixes it with your team id automatically.)
5. **AutoFill capability:** on the extension target → **+ AutoFill Credential Provider**.
6. **Add the files:**
   - Add every file in `Shared/` to **both** the app target and the AutoFill target (select both in the file inspector's Target Membership).
   - Add `App/*.swift` to the app target only.
   - Add `AutoFill/CredentialProviderViewController.swift` to the extension target only, and set it as the extension's principal class (the template's placeholder controller can be deleted).
7. **Data protection** (recommended): app target → **+ Data Protection**.
8. **Build & run** on your iPhone (a free personal team works for a 7-day install; a paid Apple Developer account avoids the weekly re-sign).
9. **Enable AutoFill:** iPhone → Settings → General → AutoFill & Passwords → turn on **vault-pm** (and turn off iCloud Passwords if you want vault-pm to be primary).

## First run / importing your passwords

- Open the app → **create your master password** (or, to share the desktop vault, sync it in — next bullet).
- **Sync from the desktop hub:** on Windows run `pm sync-server` (prints a URL like `http://100.x.y.z:8720` and a token). In the app: gear icon → paste the URL + token → Save → tap the sync button. Your vault merges in. (Reach the hub over Tailscale — install the Tailscale app on the iPhone and sign into your tailnet.)
- After the first sync your logins appear, and tapping a password field in any app/Safari → vault-pm will offer them.

## Notes / API specifics

- `import CommonCrypto` works directly on iOS 13+ (no bridging header). `CryptoKit` is iOS 13+.
- AES-GCM here uses a 12-byte nonce + 16-byte tag stored separately — byte-identical to the Node/WebCrypto sides, so a vault created anywhere decrypts here.
- The AutoFill extension requires the user to unlock (master password) when there's no active session; after the app unlocks, the shared Keychain session lets AutoFill fill without re-entry until it expires (15 min sliding). For extra security, wrap the session key read in **Face ID** via `LocalAuthentication` (an easy enhancement in `VaultStore.sessionDek()`).
- Host matching in the extension mirrors `matchHost` in the browser extension (exact host or a subdomain relationship), so lookalike domains don't match.
