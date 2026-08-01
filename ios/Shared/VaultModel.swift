// VaultModel.swift — the vault format + operations on iOS, matching src/vault.js
// and src/sync.js exactly. Codable structs decode a vault created on any device.

import Foundation

struct KDF: Codable {
    var algo: String
    var iterations: Int?
    var hash: String?
    var keylen: Int?
    var salt: String            // base64
}

struct StoredItem: Codable {
    var id: String
    var createdAt: String
    var updatedAt: String
    var enc: VaultCrypto.Enc
}

struct Vault: Codable {
    var version: Int
    var vaultId: String
    var createdAt: String
    var updatedAt: String
    var keyUpdatedAt: String
    var kdf: KDF
    var wrappedKey: VaultCrypto.Enc
    var items: [StoredItem]
    var tombstones: [String: String]   // id -> deletion time
}

struct ItemPayload: Codable {
    var name: String?
    var username: String?
    var password: String?
    var url: String?
    var notes: String?
    var totp: String?
}

struct DecryptedItem: Identifiable {
    var id: String
    var createdAt: String
    var updatedAt: String
    var payload: ItemPayload
    var name: String { payload.name ?? "" }
}

enum VaultEngine {
    static let fields = ["name", "username", "password", "url", "notes", "totp"]

    // MARK: timestamps
    private static let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    static func nowISO() -> String { iso.string(from: Date()) }
    static func ts(_ s: String?) -> TimeInterval {
        guard let s = s else { return 0 }
        return (iso.date(from: s) ?? ISO8601DateFormatter().date(from: s))?.timeIntervalSince1970 ?? 0
    }

    // MARK: creation & keys
    static func createVault(masterPassword: String) throws -> (Vault, Data) {
        let salt = VaultCrypto.randomBytes(16)
        let kdf = KDF(algo: "pbkdf2", iterations: 650_000, hash: "sha256", keylen: 32,
                      salt: salt.base64EncodedString())
        let masterKey = VaultCrypto.deriveMasterKey(password: masterPassword, salt: salt,
                                                    iterations: 650_000)
        let dek = VaultCrypto.randomBytes(32)
        let wrapped = try VaultCrypto.encrypt(key: masterKey, plaintext: dek, aad: VaultCrypto.wrapAAD)
        let now = nowISO()
        let vault = Vault(version: 2, vaultId: UUID().uuidString, createdAt: now, updatedAt: now,
                          keyUpdatedAt: now, kdf: kdf, wrappedKey: wrapped, items: [], tombstones: [:])
        return (vault, dek)
    }

    static func unlock(masterPassword: String, vault: Vault) throws -> Data {
        guard let salt = Data(base64Encoded: vault.kdf.salt) else { throw VaultError.corrupt }
        guard (vault.kdf.algo == "pbkdf2") else {
            throw VaultError.corrupt // iOS supports the portable PBKDF2 vaults
        }
        let masterKey = VaultCrypto.deriveMasterKey(
            password: masterPassword, salt: salt,
            iterations: vault.kdf.iterations ?? 650_000, keyLen: vault.kdf.keylen ?? 32)
        do {
            return try VaultCrypto.decrypt(key: masterKey, enc: vault.wrappedKey, aad: VaultCrypto.wrapAAD)
        } catch {
            throw VaultError.invalidMasterPassword
        }
    }

    // MARK: items
    static func decryptItems(vault: Vault, dek: Data) -> [DecryptedItem] {
        vault.items.compactMap { item in
            guard let plain = try? VaultCrypto.decrypt(key: dek, enc: item.enc, aad: item.id),
                  let payload = try? JSONDecoder().decode(ItemPayload.self, from: plain) else { return nil }
            return DecryptedItem(id: item.id, createdAt: item.createdAt, updatedAt: item.updatedAt,
                                 payload: payload)
        }
    }

    private static func encryptPayload(dek: Data, id: String, payload: ItemPayload) throws -> VaultCrypto.Enc {
        var clean = [String: String]()
        let mirror: [(String, String?)] = [
            ("name", payload.name), ("username", payload.username), ("password", payload.password),
            ("url", payload.url), ("notes", payload.notes), ("totp", payload.totp)
        ]
        for (k, v) in mirror { if let v = v, !v.isEmpty { clean[k] = v } }
        let data = try JSONSerialization.data(withJSONObject: clean)
        return try VaultCrypto.encrypt(key: dek, plaintext: data, aad: id)
    }

    static func addItem(vault: inout Vault, dek: Data, payload: ItemPayload) throws -> DecryptedItem {
        let id = UUID().uuidString
        let now = nowISO()
        let enc = try encryptPayload(dek: dek, id: id, payload: payload)
        vault.items.append(StoredItem(id: id, createdAt: now, updatedAt: now, enc: enc))
        vault.updatedAt = now
        return DecryptedItem(id: id, createdAt: now, updatedAt: now, payload: payload)
    }

    static func updateItem(vault: inout Vault, dek: Data, id: String, payload: ItemPayload) throws {
        guard let idx = vault.items.firstIndex(where: { $0.id == id }) else { return }
        let now = nowISO()
        vault.items[idx].enc = try encryptPayload(dek: dek, id: id, payload: payload)
        vault.items[idx].updatedAt = now
        vault.updatedAt = now
    }

    static func removeItem(vault: inout Vault, id: String) {
        vault.items.removeAll { $0.id == id }
        vault.tombstones[id] = nowISO()
        vault.updatedAt = nowISO()
    }

    // MARK: merge (port of src/sync.js)
    static func merge(_ local: Vault, _ remote: Vault) throws -> Vault {
        guard !local.vaultId.isEmpty, !remote.vaultId.isEmpty else { throw VaultError.corrupt }
        guard local.vaultId == remote.vaultId else { throw VaultError.lineageMismatch }

        let keyFrom = ts(remote.keyUpdatedAt) > ts(local.keyUpdatedAt) ? remote : local

        var byId = [String: StoredItem]()
        for it in local.items + remote.items {
            if let cur = byId[it.id] { if ts(it.updatedAt) > ts(cur.updatedAt) { byId[it.id] = it } }
            else { byId[it.id] = it }
        }
        var tombs = [String: String]()
        for src in [local.tombstones, remote.tombstones] {
            for (id, when) in src where tombs[id] == nil || ts(when) > ts(tombs[id]!) { tombs[id] = when }
        }
        var items = [StoredItem]()
        for it in byId.values {
            if let d = tombs[it.id], ts(d) >= ts(it.updatedAt) { continue }
            tombs[it.id] = nil
            items.append(it)
        }
        items.sort { ts($0.createdAt) < ts($1.createdAt) }

        var merged = local
        merged.version = max(local.version, remote.version)
        merged.keyUpdatedAt = keyFrom.keyUpdatedAt
        merged.kdf = keyFrom.kdf
        merged.wrappedKey = keyFrom.wrappedKey
        merged.items = items
        merged.tombstones = tombs
        merged.updatedAt = nowISO()
        return merged
    }
}
