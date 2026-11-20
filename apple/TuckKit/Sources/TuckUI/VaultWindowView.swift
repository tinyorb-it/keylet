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
            // Onboarding and unlock are Paper edge to edge, title bar included.
            case .noVault: OnboardingView(model: model).tuckWindowPaper()
            case .locked: UnlockView(model: model).tuckWindowPaper()
            case .unlocked: VaultBrowser(model: model).id(model.sessionID)
            }
        }
        .frame(minWidth: 640, minHeight: 520)
        .tuckNeutralControls()

    }
}

private extension View {
    /// Paper behind the whole window, title bar included (macOS).
    func tuckWindowPaper() -> some View {
        #if os(macOS)
        containerBackground(TuckTokens.Colors.paper, for: .window)
        #else
        self
        #endif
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
    /// The window's height, so sheets are never taller than the window that presents them.
    @State private var windowHeight: CGFloat = 580

    private var sheetHeight: CGFloat { min(580, max(320, windowHeight - 48)) }

    private var listed: [ItemSummary] {
        switch section {
        case .logins: hits ?? model.items
        case .trash: model.trashedItems
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            // The section picker is pinned to the top; the list or the empty state fills the rest, so the picker
            // never moves when the list empties.
            VStack(spacing: 0) {
                if !model.canEdit {
                    ReadOnlyBanner()
                        .padding(.horizontal, TuckTokens.Spacing.md)
                        .padding(.top, TuckTokens.Spacing.md)
                }
                Picker("Section", selection: $section) {
                    ForEach(VaultSection.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Section")
                .padding(TuckTokens.Spacing.md)

                Group {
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
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .frame(maxHeight: .infinity, alignment: .top)
            .searchable(text: $query, placement: .sidebar, prompt: "Search")
            .searchFocused($searchFocused)
            .toolbar {
                ToolbarItem {
                    Button { model.editorRequest = .new } label: { Label("New Login", systemImage: "plus") }
                        .help("New login (⌘N)")
                        .disabled(!model.canEdit)
                }
                ToolbarItem {
                    Button { model.lock() } label: { Label("Lock Tuck", systemImage: "lock") }
                        .help("Lock Tuck (⌘L)")
                }
            }
            .navigationSplitViewColumnWidth(min: 240, ideal: 280, max: 360)
        } detail: {
            if let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) {
                ItemDetailView(model: model, item: item) { selection = nil }
            } else {
                if section == .trash && model.trashedItems.isEmpty {
                    ContentUnavailableView("Nothing to restore", systemImage: "trash")
                } else {
                    ContentUnavailableView("Select a login", systemImage: "key.viewfinder")
                }
            }
        }
        .syncSubtitle(model)
        .sheet(item: $model.editorRequest) { request in
            VStack(alignment: .leading, spacing: 0) {
                Text(request == .new ? "New login" : "Edit login")
                    .tuckType(TuckTokens.Typography.headline)
                    .padding(.horizontal, TuckTokens.Spacing.lg)
                    .padding(.top, TuckTokens.Spacing.lg)
                    .padding(.bottom, TuckTokens.Spacing.sm)
                ItemEditorView(model: model, request: request) { model.editorRequest = nil }
            }
            .frame(width: 420, height: sheetHeight)
        }
        .sheet(item: $model.recoveryKitRequest) { request in
            RecoveryKitSheet(model: model, request: request) { model.recoveryKitRequest = nil }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .sheet(isPresented: $model.changePasswordRequested) {
            ChangePasswordView(model: model) { model.changePasswordRequested = false }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .sheet(isPresented: $model.importRequested) {
            ImportView(model: model) { model.importRequested = false }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .sheet(isPresented: $model.exportRequested) {
            ExportView(model: model) { model.exportRequested = false }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { windowHeight = $0 }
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
