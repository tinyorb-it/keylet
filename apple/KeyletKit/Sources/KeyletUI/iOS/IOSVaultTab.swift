#if os(iOS)
import SwiftUI
import KeyletKit

private enum VaultRoute: Hashable {
    case item(String)
    case trash
}

/// Vault tab: search, the hero (most recent login), then every login, favourites first.
struct IOSVaultTab: View {
    let model: AppModel
    @Binding var showSettings: Bool

    @State private var path: [VaultRoute] = []
    @State private var query = ""
    @State private var hits: [ItemSummary]?

    private var isSearching: Bool { hits != nil || !query.trimmingCharacters(in: .whitespaces).isEmpty }
    private var listed: [ItemSummary] { hits ?? model.logins }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if !model.canEdit {
                    ReadOnlyBanner()
                        .listRowInsets(EdgeInsets(top: KeyletTokens.Spacing.md, leading: KeyletTokens.Spacing.md,
                                                  bottom: KeyletTokens.Spacing.sm, trailing: KeyletTokens.Spacing.md))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
                if model.hasProtectionWarnings {
                    VaultProtectionPanel(model: model, warningsOnly: true)
                        .listRowInsets(EdgeInsets(top: KeyletTokens.Spacing.md, leading: KeyletTokens.Spacing.md,
                                                  bottom: KeyletTokens.Spacing.sm, trailing: KeyletTokens.Spacing.md))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
                if !isSearching, let hero = model.hero {
                    HeroView(model: model, item: hero.item, reason: hero.reason)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
                ForEach(listed, id: \.id) { item in
                    NavigationLink(value: VaultRoute.item(item.id)) { ItemRow(item: item) }
                        .contextMenu { copyActions(for: item) }
                        .swipeActions(edge: .leading) {
                            Button("Copy password", systemImage: "doc.on.doc") {
                                Task { await model.copy(.password, itemID: item.id) }
                            }
                            .tint(KeyletTokens.Colors.lining)
                        }
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .background(KeyletTokens.Colors.paper)
            .overlay { emptyState }
            .navigationTitle("Vault")
            .syncSubtitle(model)
            .searchable(text: $query, prompt: "Search")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .onChange(of: query) { runSearch() }
            .settingsToolbarItem(show: $showSettings)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { model.editorRequest = .new } label: { Image(systemName: "plus") }
                        .accessibilityLabel("New login")
                        .disabled(!model.canEdit)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button("Trash", systemImage: "trash") { path.append(.trash) }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .accessibilityLabel("More")
                }
            }
            .navigationDestination(for: VaultRoute.self) { route in
                switch route {
                case .item(let id): detail(id: id)
                case .trash: IOSTrashList(model: model, pop: pop)
                }
            }
        }
    }

    @ViewBuilder private var emptyState: some View {
        if listed.isEmpty {
            if isSearching {
                ContentUnavailableView.search(text: query)
            } else {
                ContentUnavailableView {
                    Label("No logins yet", systemImage: "key")
                } description: {
                    Text("Save a password and it will be waiting here, one tap away.")
                } actions: {
                    Button("Add a login", systemImage: "plus") { model.editorRequest = .new }
                        .keyletPrimaryButton()
                        .disabled(!model.canEdit)
                }
            }
        }
    }

    @ViewBuilder private func detail(id: String) -> some View {
        if let item = (model.logins + model.trashedItems.filter { $0.kind == .login }).first(where: { $0.id == id }) {
            ItemDetailView(model: model, item: item, onGone: pop)
                .navigationBarTitleDisplayMode(.inline)
                .background(KeyletTokens.Colors.paper)
        } else {
            ContentUnavailableView("Login not found", systemImage: "key.slash")
        }
    }

    @ViewBuilder private func copyActions(for item: ItemSummary) -> some View {
        Button("Copy password", systemImage: "key") { Task { await model.copy(.password, itemID: item.id) } }
        if !item.username.isEmpty {
            Button("Copy username", systemImage: "person") { Task { await model.copy(.username, itemID: item.id) } }
        }
        if item.hasTotp {
            Button("Copy code", systemImage: "clock") { Task { await model.copy(.code, itemID: item.id) } }
        }
    }

    private func pop() { if !path.isEmpty { path.removeLast() } }

    private func runSearch() {
        let q = query
        guard !q.trimmingCharacters(in: .whitespaces).isEmpty else { hits = nil; return }
        model.noteActivity()
        Task {
            let found = await model.search(q, loginsOnly: true)
            guard q == query else { return }
            hits = HeroSelection.displayOrder(found)
        }
    }
}

/// Logins in the Trash; open one to restore it or delete it forever.
private struct IOSTrashList: View {
    let model: AppModel
    let pop: () -> Void

    var body: some View {
        List(model.trashedItems.filter { $0.kind == .login }, id: \.id) { item in
            NavigationLink(value: VaultRoute.item(item.id)) { ItemRow(item: item) }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(KeyletTokens.Colors.paper)
        .overlay {
            if !model.trashedItems.contains(where: { $0.kind == .login }) {
                ContentUnavailableView("Trash is empty", systemImage: "trash",
                                       description: Text("Logins you remove wait here."))
            }
        }
        .navigationTitle("Trash")
        .navigationBarTitleDisplayMode(.inline)
    }
}

#if DEBUG
#Preview("Vault tab") {
    KeyletiOSRootView(model: PreviewSupport.model())
}

#Preview("Vault tab, accessibility size") {
    KeyletiOSRootView(model: PreviewSupport.model())
        .dynamicTypeSize(.accessibility5)
}
#endif
#endif
