// SyncClient.swift — syncs the vault with the desktop hub over Tailscale,
// identical protocol to `pm sync` (POST /vault, bearer auth, server merges).

import Foundation

enum SyncClient {
    /// Push the local vault to the hub, receive the merged vault, persist it.
    /// Returns the item count after merge.
    static func sync() async throws -> Int {
        guard let urlStr = VaultStore.syncURL(), let token = VaultStore.syncToken(),
              let url = URL(string: urlStr.hasSuffix("/") ? urlStr + "vault" : urlStr + "/vault") else {
            throw NSError(domain: "vaultpm", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Set the sync URL and token first"])
        }
        let local = try VaultStore.loadVault()

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONEncoder().encode(local)

        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
            let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
            throw NSError(domain: "vaultpm", code: code,
                          userInfo: [NSLocalizedDescriptionKey: "Sync failed (HTTP \(code))"])
        }
        let merged = try JSONDecoder().decode(Vault.self, from: data)
        // Never overwrite our vault with a foreign lineage.
        guard merged.vaultId == local.vaultId else { throw VaultError.lineageMismatch }
        try VaultStore.saveVault(merged)
        return merged.items.count
    }
}
