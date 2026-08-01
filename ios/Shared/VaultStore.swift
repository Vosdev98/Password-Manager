// VaultStore.swift — persistence shared between the app and the AutoFill
// extension via an App Group container, plus a Keychain-backed session for the
// unlocked DEK so AutoFill can work without re-typing the master password.
//
// SET THESE to your own identifiers in Xcode (see ios/README.md):
//   App Group:            group.com.vaultpm.shared
//   Keychain access group: $(AppIdentifierPrefix)com.vaultpm.shared

import Foundation
import Security

enum VaultStore {
    static let appGroup = "group.com.vaultpm.shared"
    static let keychainAccessGroup = "com.vaultpm.shared" // prefixed with your team id at runtime
    static let sessionTTL: TimeInterval = 15 * 60

    private static var containerURL: URL {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)!
    }
    private static var vaultURL: URL { containerURL.appendingPathComponent("vault.json") }

    // MARK: vault file
    static func hasVault() -> Bool { FileManager.default.fileExists(atPath: vaultURL.path) }

    static func loadVault() throws -> Vault {
        guard let data = try? Data(contentsOf: vaultURL) else { throw VaultError.noVault }
        return try JSONDecoder().decode(Vault.self, from: data)
    }

    static func saveVault(_ vault: Vault) throws {
        let data = try JSONEncoder().encode(vault)
        // Encrypt-at-rest is already inherent (the file IS ciphertext); protect the
        // file with complete-until-first-unlock data protection.
        try data.write(to: vaultURL, options: [.atomic, .completeFileProtectionUnlessOpen])
    }

    // MARK: session (unlocked DEK) in the shared Keychain
    static func startSession(dek: Data) {
        setKeychain(key: "dek", data: dek)
        let expiry = Date().addingTimeInterval(sessionTTL).timeIntervalSince1970
        sharedDefaults?.set(expiry, forKey: "dek_expiry")
    }

    static func sessionDek() -> Data? {
        guard let expiry = sharedDefaults?.double(forKey: "dek_expiry"), expiry > 0 else { return nil }
        if Date().timeIntervalSince1970 > expiry { lock(); return nil }
        // sliding expiry
        sharedDefaults?.set(Date().addingTimeInterval(sessionTTL).timeIntervalSince1970, forKey: "dek_expiry")
        return getKeychain(key: "dek")
    }

    static func lock() {
        deleteKeychain(key: "dek")
        sharedDefaults?.removeObject(forKey: "dek_expiry")
    }

    // MARK: sync config (shared)
    static var sharedDefaults: UserDefaults? { UserDefaults(suiteName: appGroup) }
    static func setSync(url: String, token: String) {
        sharedDefaults?.set(url, forKey: "sync_url")
        setKeychain(key: "sync_token", data: Data(token.utf8))
    }
    static func syncURL() -> String? { sharedDefaults?.string(forKey: "sync_url") }
    static func syncToken() -> String? { getKeychain(key: "sync_token").flatMap { String(data: $0, encoding: .utf8) } }

    // MARK: Keychain helpers (shared access group, this-device-only)
    private static func baseQuery(_ key: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecAttrAccessGroup as String: keychainAccessGroup,
        ]
    }
    private static func setKeychain(key: String, data: Data) {
        deleteKeychain(key: key)
        var q = baseQuery(key)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
    private static func getKeychain(key: String) -> Data? {
        var q = baseQuery(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }
    private static func deleteKeychain(key: String) {
        SecItemDelete(baseQuery(key) as CFDictionary)
    }
}
