// VaultPMApp.swift — app entry point.

import SwiftUI

@main
struct VaultPMApp: App {
    @StateObject private var model = VaultViewModel()
    var body: some Scene {
        WindowGroup {
            ContentView().environmentObject(model)
        }
    }
}

/// Shared state for the app UI. The AutoFill extension has its own lightweight
/// path (see CredentialProviderViewController) but reuses the same Shared/ code.
final class VaultViewModel: ObservableObject {
    @Published var vault: Vault?
    @Published var items: [DecryptedItem] = []
    @Published var unlocked = false
    @Published var error: String?

    private var dek: Data?

    var hasVault: Bool { VaultStore.hasVault() }

    func bootstrap() {
        if let dek = VaultStore.sessionDek(), let v = try? VaultStore.loadVault() {
            self.dek = dek; self.vault = v; self.unlocked = true; refresh()
        }
    }

    func create(master: String) {
        do {
            let (v, dek) = try VaultEngine.createVault(masterPassword: master)
            try VaultStore.saveVault(v)
            VaultStore.startSession(dek: dek)
            self.vault = v; self.dek = dek; self.unlocked = true; refresh()
        } catch { self.error = error.localizedDescription }
    }

    func unlock(master: String) {
        do {
            let v = try VaultStore.loadVault()
            let dek = try VaultEngine.unlock(masterPassword: master, vault: v)
            VaultStore.startSession(dek: dek)
            self.vault = v; self.dek = dek; self.unlocked = true; refresh()
        } catch { self.error = error.localizedDescription }
    }

    func lock() {
        VaultStore.lock(); dek = nil; vault = nil; items = []; unlocked = false
    }

    func refresh() {
        guard let v = vault, let dek = dek else { return }
        items = VaultEngine.decryptItems(vault: v, dek: dek).sorted { $0.name.lowercased() < $1.name.lowercased() }
    }

    func add(_ payload: ItemPayload) {
        guard var v = vault, let dek = dek else { return }
        do { _ = try VaultEngine.addItem(vault: &v, dek: dek, payload: payload)
             try VaultStore.saveVault(v); vault = v; refresh() }
        catch { self.error = error.localizedDescription }
    }

    func update(id: String, _ payload: ItemPayload) {
        guard var v = vault, let dek = dek else { return }
        do { try VaultEngine.updateItem(vault: &v, dek: dek, id: id, payload: payload)
             try VaultStore.saveVault(v); vault = v; refresh() }
        catch { self.error = error.localizedDescription }
    }

    func remove(id: String) {
        guard var v = vault else { return }
        VaultEngine.removeItem(vault: &v, id: id)
        try? VaultStore.saveVault(v); vault = v; refresh()
    }

    @MainActor func sync() async {
        do { _ = try await SyncClient.sync(); vault = try VaultStore.loadVault(); refresh() }
        catch { self.error = error.localizedDescription }
    }
}
