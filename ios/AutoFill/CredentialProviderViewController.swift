// CredentialProviderViewController.swift — the iOS AutoFill extension. iOS calls
// this when the user taps a password field in any app/Safari and picks vault-pm.
// It reads the SAME shared vault (App Group) and session key (Keychain) the main
// app writes, so unlocking in the app lets AutoFill work here.
//
// Reuses everything in ios/Shared/. Add this file to the AutoFill target and add
// the Shared/*.swift files to BOTH targets (see ios/README.md).

import AuthenticationServices
import UIKit

class CredentialProviderViewController: ASCredentialProviderViewController,
                                        UITableViewDataSource, UITableViewDelegate {

    private let table = UITableView()
    private var matches: [DecryptedItem] = []
    private var serviceHost: String?

    override func viewDidLoad() {
        super.viewDidLoad()
        table.frame = view.bounds
        table.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        table.dataSource = self
        table.delegate = self
        view.addSubview(table)
        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel, target: self, action: #selector(cancel))
    }

    // Called with the domains of the app/site requesting credentials.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        serviceHost = serviceIdentifiers.first.flatMap { host(from: $0.identifier) }
        loadMatches()
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // We don't pre-register identities, so always require our UI to appear.
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    // MARK: load
    private func loadMatches() {
        guard let dek = VaultStore.sessionDek(), let vault = try? VaultStore.loadVault() else {
            promptUnlock()
            return
        }
        let all = VaultEngine.decryptItems(vault: vault, dek: dek)
        if let h = serviceHost {
            matches = all.filter { hostMatch(itemURL: $0.payload.url, pageHost: h) }
            if matches.isEmpty { matches = all } // fall back to the full list
        } else {
            matches = all
        }
        matches.sort { $0.name.lowercased() < $1.name.lowercased() }
        table.reloadData()
    }

    private func promptUnlock() {
        let alert = UIAlertController(title: "Unlock vault-pm",
                                      message: "Enter your master password", preferredStyle: .alert)
        alert.addTextField { $0.isSecureTextEntry = true; $0.placeholder = "Master password" }
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in self.cancel() })
        alert.addAction(UIAlertAction(title: "Unlock", style: .default) { _ in
            let pw = alert.textFields?.first?.text ?? ""
            guard let vault = try? VaultStore.loadVault(),
                  let dek = try? VaultEngine.unlock(masterPassword: pw, vault: vault) else {
                self.promptUnlock(); return
            }
            VaultStore.startSession(dek: dek)
            self.loadMatches()
        })
        present(alert, animated: true)
    }

    // MARK: table
    func tableView(_ t: UITableView, numberOfRowsInSection s: Int) -> Int { matches.count }
    func tableView(_ t: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let cell = t.dequeueReusableCell(withIdentifier: "c") ?? UITableViewCell(style: .subtitle, reuseIdentifier: "c")
        let item = matches[ip.row]
        cell.textLabel?.text = item.name
        cell.detailTextLabel?.text = item.payload.username
        return cell
    }
    func tableView(_ t: UITableView, didSelectRowAt ip: IndexPath) {
        let item = matches[ip.row]
        let cred = ASPasswordCredential(user: item.payload.username ?? "", password: item.payload.password ?? "")
        extensionContext.completeRequest(withSelectedCredential: cred)
    }

    @objc private func cancel() {
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
    }

    // MARK: host matching (same rules as extension/lib/vault.js matchHost)
    private func host(from identifier: String) -> String {
        if let u = URL(string: identifier.contains("://") ? identifier : "https://\(identifier)"),
           let h = u.host { return h.lowercased() }
        return identifier.lowercased()
    }
    private static let publicSuffixes: Set<String> = [
        "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "web.app",
        "firebaseapp.com", "herokuapp.com", "appspot.com", "azurewebsites.net",
        "cloudfront.net", "amazonaws.com", "glitch.me", "repl.co", "surge.sh",
        "onrender.com", "fly.dev", "workers.dev", "r2.dev",
        "co.uk", "com.au", "co.jp", "co.nz", "com.br",
    ]
    private func hostMatch(itemURL: String?, pageHost: String) -> Bool {
        guard let raw = itemURL else { return false }
        let ih = host(from: raw).replacingOccurrences(of: "^www\\.", with: "", options: .regularExpression)
        let h = pageHost.replacingOccurrences(of: "^www\\.", with: "", options: .regularExpression)
        if ih == h { return true }
        // page is a subdomain of the stored host, and the stored host isn't a shared suffix
        if h.hasSuffix("." + ih) && !Self.publicSuffixes.contains(ih) { return true }
        return false
    }
}
