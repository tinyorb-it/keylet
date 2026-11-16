import SwiftUI
import TuckKit

/// Content of the macOS main window: onboarding, unlock or the vault, depending on phase.
public struct VaultWindowView: View {
    let model: AppModel
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        Group {
            switch model.phase {
            case .starting: ProgressView().controlSize(.small)
            case .noVault: OnboardingView(model: model)
            case .locked: UnlockView(model: model)
            case .unlocked: VaultBrowser(model: model).id(model.sessionID)
            }
        }
        .frame(minWidth: 640, minHeight: 440)
        .tint(TuckTokens.Colors.lining)
    }
}

private enum VaultSection: String, CaseIterable {
    case logins = "Logins"
    case trash = "Trash"
}

private struct VaultBrowser: View {
    let model: AppModel
    @State private var section = VaultSection.logins
    @State private var selection: String?
    @State private var query = ""
    @State private var hits: [ItemSummary]?
    @FocusState private var searchFocused: Bool

    private var listed: [ItemSummary] {
        switch section {
        case .logins: hits ?? model.items
        case .trash: model.trashedItems
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            VStack(spacing: 0) {
                Picker("Section", selection: $section) {
                    ForEach(VaultSection.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Section")
                .padding(TuckTokens.Spacing.md)

                if listed.isEmpty {
                    ContentUnavailableView(
                        section == .trash ? "Trash is empty" : (hits != nil ? "No matches" : "No logins yet"),
                        systemImage: section == .trash ? "trash" : "key",
                        description: Text(section == .trash ? "Logins you remove wait here." : hits != nil ? "Try a different search." : "Add your first login with the + button."))
                } else {
                    List(listed, id: \.id, selection: $selection) { item in
                        VaultRow(item: item)
                    }
                    .listStyle(.sidebar)
                }
            }
            .searchable(text: $query, placement: .sidebar, prompt: "Search")
            .searchFocused($searchFocused)
            .toolbar {
                ToolbarItem {
                    Button { model.editorRequest = .new } label: { Label("New Login", systemImage: "plus") }
                        .help("New login (⌘N)")
                }
            }
            .navigationSplitViewColumnWidth(min: 240, ideal: 280, max: 360)
        } detail: {
            if let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) {
                ItemDetailView(model: model, item: item) { selection = nil }
            } else {
                ContentUnavailableView("Select a login", systemImage: "key.viewfinder")
            }
        }
        .sheet(item: $model.editorRequest) { request in
            VStack(alignment: .leading, spacing: 0) {
                Text(request == .new ? "New login" : "Edit login")
                    .tuckType(TuckTokens.Typography.headline)
                    .padding(.horizontal, TuckTokens.Spacing.lg)
                    .padding(.top, TuckTokens.Spacing.lg)
                    .padding(.bottom, TuckTokens.Spacing.sm)
                ItemEditorView(model: model, request: request) { model.editorRequest = nil }
            }
            .frame(width: 420, height: 580)
        }
        .sheet(item: $model.recoveryKitRequest) { request in
            RecoveryKitSheet(model: model, request: request) { model.recoveryKitRequest = nil }
                .frame(width: 460, height: 620)
        }
        .onChange(of: query) { runSearch() }
        .onChange(of: section) { selection = nil }
        .onChange(of: model.findTick) { searchFocused = true }
    }

    private func runSearch() {
        let q = query
        guard !q.trimmingCharacters(in: .whitespaces).isEmpty else { hits = nil; return }
        Task {
            let found = await model.search(q)
            guard q == query else { return }
            hits = HeroSelection.displayOrder(found)
        }
    }
}

private struct VaultRow: View {
    let item: ItemSummary
    var body: some View {
        ItemRow(item: item).tag(item.id)
    }
}
