# Building Vault PM on a Mac

This is the work left for macOS and iPhone. The Windows side is done: Vault PM
hosts a sync hub on `127.0.0.1:8720` and Tailscale forwards it to the user's own
devices. **Connect devices** in Vault PM shows a code shaped like
`http://<tailscale-ip>:8720#<token>`.

Rules that apply throughout:

- Test only with throwaway vaults. Set `PM_HOME` to a temporary folder on the Mac
  and use a second throwaway hub; never point a test at the user's real vault.
- The user types the master password and pastes the connection code themselves.
- Never put a vault, a connection code or a token in the repo. Run
  `git config core.hooksPath .githooks` once after cloning.
- A device must adopt the existing vault, never create its own. Separately
  created vaults have different keys and cannot be merged.

## 1. Mac app

All vault, sync and screen code in `src/` is shared and needs no changes in
principle: `node src/cli.js serve` already offers "Connect to that vault" on
first run, syncs after every change and once a minute.

1. Run `npm test` on the Mac first and fix anything specific to macOS.
2. Build a small native window, the equivalent of `desktop/VaultPM.cs`: SwiftUI
   or AppKit with a `WKWebView`. It starts `node src/cli.js serve --port <free
   port>`, waits until it answers, and shows it.
3. Match the Windows shell's safety: one instance; the server is killed when the
   app quits or crashes (an orphan would keep an unlocked key in memory);
   navigation is pinned to the one loopback origin; no popups; a non-persistent
   website data store.
4. Handle what `WKWebView` leaves to the app: `alert` and `confirm` panels
   (deleting depends on `confirm`), the file picker for Import, clipboard writes
   from the Copy buttons, and Cut/Copy/Paste through a standard Edit menu.
5. Bundle a Node runtime so the app does not depend on a system install. Install
   to `/Applications`.

Done when: a throwaway vault from another computer can be joined, items sync both
ways, bulk delete and Import work in the window, and quitting leaves no `node`
process behind.

## 2. iPhone app and AutoFill

The Swift source in `ios/` has never been compiled. Setup steps are in
`ios/README.md`. Known gaps to close:

1. **Join an existing vault.** The app can only create one, which can never sync
   with the desktop. Add a first-run "Connect to my vault" that takes the code,
   does `GET /vault` with the bearer token, saves the result, and then asks for
   the master password. Refuse if the phone already has a different vault with
   items. Offer scanning the code later if useful; pasting is enough to start.
2. **Allow HTTP to Tailscale.** App Transport Security blocks plain HTTP. Add an
   exception limited to `100.64.0.0/10` (address ranges need iOS 17+). Traffic is
   already encrypted by Tailscale and the vault is encrypted inside it. Do not
   allow arbitrary loads.
3. **Lost edits during sync.** `SyncClient.sync()` saves the hub's reply over
   whatever is stored. Reload the local vault after the request and merge the
   reply into it, keeping the local `kdf`, `wrappedKey` and `keyUpdatedAt`, as
   `runSync` in `src/sync-server.js` does.
4. **Sync automatically** on unlock, after each change, and when the app returns
   to the foreground.
5. **Face ID** to unlock, so AutoFill does not need the master password each
   time. Keep the key in the Keychain, this device only, invalidated when the
   enrolled faces change.
6. Create the Xcode project and commit it, with both targets, the App Group and
   Keychain Sharing.

Done when: the app builds, a throwaway vault joins and syncs in the simulator
against a test hub, and AutoFill offers a login on the user's own iPhone.

Installing on a phone needs the user's Apple ID in Xcode. With a free account the
app expires after 7 days; check whether the AutoFill capability is offered to a
free team before relying on it.
