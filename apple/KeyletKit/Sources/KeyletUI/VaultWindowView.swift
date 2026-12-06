import SwiftUI
import KeyletKit

/// Content of the macOS main window: onboarding, unlock or the vault, depending on phase.
public struct VaultWindowView: View {
    let model: AppModel
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        Group {
            switch model.phase {
            case .starting: ProgressView().controlSize(.small)
            // Onboarding and unlock are Paper edge to edge, title bar included.
            case .noVault: OnboardingView(model: model).keyletWindowPaper()
            case .locked: UnlockView(model: model).keyletWindowPaper()
            case .unlocked: VaultBrowser(model: model).id(model.sessionID)
            case .removed: RemovedDeviceView(model: model).keyletWindowPaper()
            }
        }
        .frame(minWidth: 640, minHeight: 520)
        .keyletNeutralControls()
        .siteIcons(model)

    }
}

private extension View {
    /// Paper behind the whole window, title bar included (macOS).
    func keyletWindowPaper() -> some View {
        #if os(macOS)
        containerBackground(KeyletTokens.Colors.paper, for: .window)
        #else
        self
        #endif
    }
}

#if os(macOS)
/// What the vault window has selected, published to the menu bar commands (Item menu) with `focusedSceneValue`.
public struct SelectedVaultItem {
    public let id: String
    public let trashed: Bool
    /// True while the search field has focus: ⌘⌫ there means "delete to line start", not Move to Trash
    /// (AppKit offers menu key equivalents before the text field sees the key).
    public let editingText: Bool
    /// Moves to Trash / restores / deletes forever, then clears the selection like the toolbar does.
    public let moveToTrash: @MainActor () -> Void
    public let restore: @MainActor () -> Void
}

public extension FocusedValues {
    @Entry var selectedVaultItem: SelectedVaultItem?
    /// The vault window's section, so the View menu can switch it (⌘1 to ⌘3).
    @Entry var vaultSection: Binding<VaultSection>?
}
#endif

public enum VaultSection: String, CaseIterable {
    case logins = "Logins"
    case codes = "Codes"
    case trash = "Trash"
}

/// Which logins the Codes section lists: not in the Trash, and with a one-time code.
enum CodesSection {
    static func filter(_ items: [ItemSummary]) -> [ItemSummary] {
        items.filter { $0.hasTotp && !$0.trashed }
    }
}

private struct VaultBrowser: View {
    let model: AppModel
    @State private var section = VaultSection.logins
    @State private var selection: String?
    @State private var query = ""
    @State private var hits: [ItemSummary]?
    @FocusState private var searchFocused: Bool
    @State private var ticker = CodeTicker()
    /// The checkbox mode of the Logins list (#29).
    @State private var bulk = BulkSelection()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// The window's height, so sheets are never taller than the window that presents them.
    @State private var windowHeight: CGFloat = 580

    /// Leading edge of the content toolbar on the Mac (next to the sidebar toggle, as before).
    private static var actionPlacement: ToolbarItemPlacement {
        #if os(macOS)
        .navigation
        #else
        .automatic
        #endif
    }

    private var sheetHeight: CGFloat { min(580, max(320, windowHeight - 48)) }

    private var listed: [ItemSummary] {
        switch section {
        case .logins: hits ?? model.items
        case .codes: CodesSection.filter(hits ?? model.items)
        case .trash: model.trashedItems
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            // The list (or the empty state) fills the whole column and scrolls under the section picker and the
            // search field; the system blurs what passes under them (scroll-edge effect, #33). The picker is a safe-
            // area bar, so it stays pinned and the list starts below it.
            Group {
                if listed.isEmpty {
                    if section == .codes {
                        ContentUnavailableView(
                            hits != nil ? "No matches" : "No one-time codes",
                            systemImage: "clock",
                            description: Text(hits != nil ? "Try a different search." : "Logins with a one-time code show up here."))
                    } else {
                        ContentUnavailableView(
                            section == .trash ? "Trash is empty" : (hits != nil ? "No matches" : "No logins yet"),
                            systemImage: section == .trash ? "trash" : "key",
                            description: Text(section == .trash ? "Logins you remove wait here." : hits != nil ? "Try a different search." : "Add your first login with the + button."))
                    }
                } else if section == .codes {
                    #if os(macOS)
                    List(listed, id: \.id, selection: $selection) { item in
                        CodeListRow(model: model, item: item, code: ticker.codes[item.id])
                    }
                    .listStyle(.sidebar)
                    .liveCodes(ticker, ids: listed.map(\.id), model: model)
                    #endif
                } else {
                    List(listed, id: \.id, selection: $selection) { item in
                        VaultRow(item: item, selected: selection == item.id, rowSelection: rowSelection(for: item))
                    }
                    .listStyle(.sidebar)
                    #if os(macOS)
                    // ⌘A while the checkbox mode is on (the search field keeps its own ⌘A).
                    .onKeyPress("a", phases: .down) { press in
                        guard bulk.isActive, press.modifiers == .command else { return .ignored }
                        bulk.selectAll(listed.map(\.id))
                        return .handled
                    }
                    #endif
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .safeAreaBar(edge: .top, spacing: 0) {
                VStack(spacing: 0) {
                    if !model.canEdit {
                        ReadOnlyBanner()
                            .padding(.horizontal, KeyletTokens.Spacing.md)
                            .padding(.top, KeyletTokens.Spacing.md)
                    }
                    Picker("Section", selection: $section) {
                        ForEach(VaultSection.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .accessibilityLabel("Section")
                    .padding(KeyletTokens.Spacing.md)
                }
            }
            #if os(macOS)
            .safeAreaBar(edge: .bottom, spacing: 0) {
                if bulk.isActive && section == .logins {
                    BulkActionBar(
                        count: bulk.count, allFavourite: allCheckedAreFavourite, canEdit: model.canEdit,
                        favourite: { applyFavourite() }, trash: { trashChecked() }, done: { endBulk(animated: true) })
                        .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                }
            }
            #endif
            .searchable(text: $query, placement: .sidebar, prompt: "Search")
            .searchFocused($searchFocused)
            .navigationSplitViewColumnWidth(
                min: SidebarSnap.minWidth, ideal: SidebarSnap.defaultWidth, max: SidebarSnap.maxWidth)
        } detail: {
            if model.devicesPageRequested {
                DevicesView(model: model, page: true)
            } else if let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) {
                ItemDetailView(model: model, item: item) { selection = nil }
            } else {
                if section == .trash && model.trashedItems.isEmpty {
                    ContentUnavailableView("Nothing to restore", systemImage: "trash")
                } else {
                    ContentUnavailableView("Select a login", systemImage: "key.viewfinder")
                }
            }
        }
        // Window-level actions sit in the window toolbar, not in the sidebar column's. A toolbar declared inside the
        // sidebar column is laid out against the sidebar's trailing edge, so while the column animates open or closed
        // AppKit re-lays out and re-renders every item (and its glass) on each frame. That was half the main-thread time
        // of the animation (the #11 stutter); items in the window toolbar keep their place and the animation is
        // just the split view's frame.
        .toolbar {
            ToolbarItem(placement: Self.actionPlacement) {
                Button { model.editorRequest = .new } label: { Label("New Login", systemImage: "plus") }
                    .help("New login (⌘N)")
                    .disabled(!model.canEdit)
            }
            #if os(macOS)
            ToolbarItem(placement: Self.actionPlacement) {
                Button { model.devicesPageRequested.toggle() } label: {
                    Label("Devices and Recovery Kit", systemImage: "laptopcomputer.and.iphone")
                }
                .help("Devices and Recovery Kit (⌘4)")
                .accessibilityIdentifier("toolbar.devices")
            }
            ToolbarItem(placement: Self.actionPlacement) {
                Button { model.generatorRequested = true } label: { Label("Password Generator…", systemImage: "dice") }
                    .help("Password Generator (⌥⌘G)")
            }
            if section == .trash && !model.trashedItems.isEmpty {
                ToolbarItem(placement: Self.actionPlacement) {
                    Button { model.emptyTrashRequested = true } label: { Label("Empty Trash…", systemImage: "trash.slash") }
                        .help("Delete everything in the Trash forever")
                        .disabled(!model.canEdit)
                }
            }
            #endif
            ToolbarItem(placement: Self.actionPlacement) {
                Button { model.lock() } label: { Label("Lock Keylet", systemImage: "lock") }
                    .help("Lock Keylet (⌘L)")
            }
        }
        .syncSubtitle(model)
        #if os(macOS)
        .sidebarSnapping()
        // Esc with an item open closes it (back to "Select a login"). A sheet (the editor) takes Esc first, and the
        // search field uses it to clear itself before it gets here.
        .onExitCommand {
            if model.addDeviceRequested { model.endAddDevice() }
            else if model.devicesPageRequested { model.devicesPageRequested = false }
            else if bulk.isActive { endBulk(animated: false) }
            else if selection != nil { selection = nil }
        }
        .focusedSceneValue(\.selectedVaultItem, selectedItem)
        .focusedSceneValue(\.vaultSection, $section)
        .confirmationDialog("Empty the Trash?", isPresented: $model.emptyTrashRequested) {
            Button("Empty Trash", role: .destructive) {
                Task { await model.emptyTrash(); selection = nil }
            }
        } message: {
            let n = model.trashedItems.count
            Text("Deletes \(n) \(n == 1 ? "login" : "logins") forever. This can't be undone.")
        }
        #endif
        .sheet(item: $model.editorRequest) { request in
            VStack(alignment: .leading, spacing: 0) {
                Text(request == .new ? "New login" : "Edit login")
                    .keyletType(KeyletTokens.Typography.headline)
                    .padding(.horizontal, KeyletTokens.Spacing.lg)
                    .padding(.top, KeyletTokens.Spacing.lg)
                    .padding(.bottom, KeyletTokens.Spacing.sm)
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
        #if os(macOS)
        .sheet(isPresented: $model.generatorRequested) {
            VStack(spacing: 0) {
                HStack {
                    Text("Password Generator").keyletType(KeyletTokens.Typography.headline)
                    Spacer()
                }
                .padding(.horizontal, KeyletTokens.Spacing.lg)
                .padding(.top, KeyletTokens.Spacing.lg)
                .padding(.bottom, KeyletTokens.Spacing.sm)
                GenerateSheet(model: model)
                HStack {
                    Spacer()
                    Button("Done") { model.generatorRequested = false }
                        .keyboardShortcut(.defaultAction)
                }
                .padding(KeyletTokens.Spacing.lg)
            }
            .frame(width: 420, height: sheetHeight)
        }
        #endif
        .sheet(isPresented: $model.exportRequested) {
            ExportView(model: model) { model.exportRequested = false }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { windowHeight = $0 }
        .onChange(of: query) { runSearch() }
        .onChange(of: section) { selection = nil; model.devicesPageRequested = false; endBulk(animated: false) }
        .onChange(of: selection) { _, new in if new != nil { model.devicesPageRequested = false } }
        // Leaving the page closes an Add a device in progress (and its open network).
        .onChange(of: model.devicesPageRequested) { _, shown in
            if shown { selection = nil } else { model.endAddDevice() }
        }
        // Rows that leave the list (a search, a sync, a trash) leave the selection too.
        .onChange(of: listed.map(\.id)) { bulk.prune(keeping: listed.map(\.id)) }
        .onChange(of: model.findTick) { searchFocused = true }
    }

    #if os(macOS)
    private func rowSelection(for item: ItemSummary) -> RowSelection? {
        guard section == .logins else { return nil }
        return RowSelection(active: bulk.isActive, checked: bulk.contains(item.id)) { extend in
            withAnimation(reduceMotion ? nil : .keylet(0.18)) {
                if extend { bulk.extend(to: item.id, in: listed.map(\.id)) } else { bulk.toggle(item.id) }
            }
        }
    }

    private var checkedItems: [ItemSummary] { listed.filter { bulk.contains($0.id) } }
    private var allCheckedAreFavourite: Bool { !checkedItems.isEmpty && checkedItems.allSatisfy(\.favorite) }

    private func endBulk(animated: Bool) {
        withAnimation(animated && !reduceMotion ? .keylet(0.18) : nil) { bulk.exit() }
    }

    private func applyFavourite() {
        let ids = checkedItems.map(\.id)
        let make = !allCheckedAreFavourite
        Task {
            await model.setFavorite(make, ids: ids)
            endBulk(animated: true)
        }
    }

    private func trashChecked() {
        let ids = checkedItems.map(\.id)
        Task {
            await model.trash(ids: ids)
            if let selection, ids.contains(selection) { self.selection = nil }
            endBulk(animated: true)
        }
    }

    private var selectedItem: SelectedVaultItem? {
        guard let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) else { return nil }
        return SelectedVaultItem(
            id: id, trashed: item.trashed, editingText: searchFocused,
            moveToTrash: { Task { await model.trash(id: id); selection = nil } },
            restore: { Task { await model.restore(id: id); selection = nil } })
    }
    #endif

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

#if os(macOS)
/// A Codes-section row: identity, the live code with its countdown, and a copy button.
private struct CodeListRow: View {
    let model: AppModel
    let item: ItemSummary
    let code: TotpCode?

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            ItemIdentity(item: item)
            Spacer(minLength: 0)
            // The code is the control: click it and it reads "Copied" for 1.5 s (no copy icon, #22).
            CodeCopyButton(
                code: code, copied: model.isCopied(.code, itemID: item.id),
                animated: model.lastCopy?.animated ?? true
            ) { Task { await model.copy(.code, itemID: item.id) } }
        }
        .tag(item.id)
    }
}
#endif

/// A Logins or Trash row. Selection is the system's sidebar selection; hovering a row that isn't selected shows the
/// vibrant fill, the same hover the Pocket's rows have.
private struct VaultRow: View {
    let item: ItemSummary
    let selected: Bool
    #if os(macOS)
    var rowSelection: RowSelection?
    #endif
    @State private var hovering = false

    var body: some View {
        #if os(macOS)
        ItemRow(item: item, selection: rowSelection)
            .tag(item.id)
            .onHover { hovering = $0 }
            // Checked rows keep the stronger fill; clicking elsewhere in the row still opens the login.
            .listRowBackground(
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous)
                    .fill(KeyletFill(strong: rowSelection?.checked == true))
                    .opacity(rowSelection?.checked == true || (hovering && !selected) ? 1 : 0)
                    .padding(.horizontal, KeyletTokens.Spacing.xs))
        #else
        ItemRow(item: item)
            .tag(item.id)
        #endif
    }
}

#if os(macOS)
/// The bar at the bottom of the sidebar while rows are checked: how many, Favourite, Move to Trash, Done.
/// (Export of a subset isn't supported by the core, so it isn't offered here.)
private struct BulkActionBar: View {
    let count: Int
    let allFavourite: Bool
    let canEdit: Bool
    let favourite: () -> Void
    let trash: () -> Void
    let done: () -> Void

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Text(count == 0 ? "None selected" : "\(count) selected")
                .keyletType(KeyletTokens.Typography.title)
                .monospacedDigit()
                .lineLimit(1)
                .accessibilityIdentifier("bulk.count")
            Spacer(minLength: 0)
            Button(action: favourite) { Image(systemName: allFavourite ? "star.slash" : "star") }
                .buttonStyle(KeyletIconButtonStyle())
                .disabled(count == 0 || !canEdit)
                .help(allFavourite ? "Remove from favourites" : "Add to favourites")
                .accessibilityLabel(allFavourite ? "Remove from favourites" : "Add to favourites")
                .accessibilityIdentifier("bulk.favourite")
            Button(action: trash) { Image(systemName: "trash") }
                .buttonStyle(KeyletIconButtonStyle())
                .disabled(count == 0 || !canEdit)
                .help("Move to Trash")
                .accessibilityLabel("Move to Trash")
                .accessibilityIdentifier("bulk.trash")
            Button("Done", action: done)
                .buttonStyle(KeyletButtonStyle())
                .fixedSize()
                .help("Done (Esc)")
                .accessibilityIdentifier("bulk.done")
        }
        .padding(KeyletTokens.Spacing.md)
        .accessibilityElement(children: .contain)
    }
}
#endif
