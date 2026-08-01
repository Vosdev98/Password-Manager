// ContentView.swift — the app UI: unlock/create, list, detail/edit, generate, sync.

import SwiftUI

struct ContentView: View {
    @EnvironmentObject var model: VaultViewModel

    var body: some View {
        Group {
            if model.unlocked {
                VaultListView()
            } else {
                LockView()
            }
        }
        .onAppear { model.bootstrap() }
        .alert("Error", isPresented: .constant(model.error != nil)) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error ?? "") }
    }
}

struct LockView: View {
    @EnvironmentObject var model: VaultViewModel
    @State private var master = ""
    @State private var confirm = ""

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.shield").font(.system(size: 48)).foregroundColor(.accentColor)
            Text("vault-pm").font(.title.bold())
            if model.hasVault {
                Text("Enter your master password").foregroundColor(.secondary)
                SecureField("Master password", text: $master).textFieldStyle(.roundedBorder)
                Button("Unlock") { model.unlock(master: master); master = "" }
                    .buttonStyle(.borderedProminent).disabled(master.isEmpty)
            } else {
                Text("Create a master password. It can't be recovered — back up your vault.")
                    .font(.footnote).foregroundColor(.secondary).multilineTextAlignment(.center)
                SecureField("Master password", text: $master).textFieldStyle(.roundedBorder)
                SecureField("Confirm", text: $confirm).textFieldStyle(.roundedBorder)
                Button("Create vault") {
                    if master == confirm && !master.isEmpty { model.create(master: master) }
                    else { model.error = "Passwords don't match" }
                    master = ""; confirm = ""
                }.buttonStyle(.borderedProminent).disabled(master.isEmpty)
            }
        }
        .padding(28)
    }
}

struct VaultListView: View {
    @EnvironmentObject var model: VaultViewModel
    @State private var search = ""
    @State private var showAdd = false
    @State private var showSettings = false

    var filtered: [DecryptedItem] {
        search.isEmpty ? model.items : model.items.filter {
            "\($0.name) \($0.payload.username ?? "") \($0.payload.url ?? "")".lowercased()
                .contains(search.lowercased())
        }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(filtered) { item in
                    NavigationLink(destination: ItemDetailView(item: item)) {
                        VStack(alignment: .leading) {
                            Text(item.name).font(.body)
                            if let u = item.payload.username { Text(u).font(.caption).foregroundColor(.secondary) }
                        }
                    }
                }
            }
            .searchable(text: $search)
            .navigationTitle("Vault")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) { Button("Lock") { model.lock() } }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button { showSettings = true } label: { Image(systemName: "gearshape") }
                    Button { Task { await model.sync() } } label: { Image(systemName: "arrow.triangle.2.circlepath") }
                    Button { showAdd = true } label: { Image(systemName: "plus") }
                }
            }
            .sheet(isPresented: $showAdd) { ItemEditView(existing: nil) }
            .sheet(isPresented: $showSettings) { SyncSettingsView() }
        }
    }
}

struct SyncSettingsView: View {
    @Environment(\.dismiss) var dismiss
    @State private var url = VaultStore.syncURL() ?? ""
    @State private var token = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Sync hub (Tailscale)") {
                    TextField("http://100.x.y.z:8720", text: $url)
                        .autocapitalization(.none).keyboardType(.URL)
                    SecureField("Sync token (from `pm sync-server`)", text: $token)
                    Text("Run `pm sync-server` on your desktop to get the URL + token.")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .navigationTitle("Sync settings")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        VaultStore.setSync(url: url, token: token.isEmpty ? (VaultStore.syncToken() ?? "") : token)
                        dismiss()
                    }.disabled(url.isEmpty)
                }
            }
        }
    }
}

struct ItemDetailView: View {
    @EnvironmentObject var model: VaultViewModel
    let item: DecryptedItem
    @State private var reveal = false
    @State private var showEdit = false

    var body: some View {
        Form {
            if let u = item.payload.username {
                row("Username", u)
            }
            if let p = item.payload.password {
                HStack {
                    Text("Password").foregroundColor(.secondary)
                    Spacer()
                    Text(reveal ? p : "••••••••").font(.system(.body, design: .monospaced))
                    Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye") }
                    Button { UIPasteboard.general.string = p } label: { Image(systemName: "doc.on.doc") }
                }
            }
            if let url = item.payload.url { row("URL", url) }
            if let n = item.payload.notes { row("Notes", n) }
        }
        .navigationTitle(item.name)
        .toolbar {
            Button("Edit") { showEdit = true }
        }
        .sheet(isPresented: $showEdit) { ItemEditView(existing: item) }
    }

    func row(_ label: String, _ value: String) -> some View {
        HStack { Text(label).foregroundColor(.secondary); Spacer()
            Text(value).textSelection(.enabled) }
    }
}

struct ItemEditView: View {
    @EnvironmentObject var model: VaultViewModel
    @Environment(\.dismiss) var dismiss
    let existing: DecryptedItem?
    @State private var name = ""; @State private var username = ""
    @State private var password = ""; @State private var url = ""; @State private var notes = ""

    var body: some View {
        NavigationStack {
            Form {
                TextField("Name", text: $name).autocapitalization(.none)
                TextField("Username", text: $username).autocapitalization(.none)
                HStack {
                    SecureField("Password", text: $password)
                    Button { password = PasswordGenerator.generate() } label: { Image(systemName: "gear") }
                }
                TextField("URL", text: $url).autocapitalization(.none).keyboardType(.URL)
                TextField("Notes", text: $notes, axis: .vertical)
                if let e = existing {
                    Button("Delete", role: .destructive) { model.remove(id: e.id); dismiss() }
                }
            }
            .navigationTitle(existing == nil ? "New login" : "Edit")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let p = ItemPayload(name: name, username: username.isEmpty ? nil : username,
                                            password: password.isEmpty ? nil : password,
                                            url: url.isEmpty ? nil : url, notes: notes.isEmpty ? nil : notes, totp: nil)
                        if let e = existing { model.update(id: e.id, p) } else { model.add(p) }
                        dismiss()
                    }.disabled(name.isEmpty)
                }
            }
            .onAppear {
                if let e = existing {
                    name = e.name; username = e.payload.username ?? ""; password = e.payload.password ?? ""
                    url = e.payload.url ?? ""; notes = e.payload.notes ?? ""
                }
            }
        }
    }
}
