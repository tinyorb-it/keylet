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
            case .unlocked:
                #if os(macOS)
                VaultBrowser(model: model).id(model.sessionID)
                #else
                EmptyView()
                #endif
            case .removed: RemovedDeviceView(model: model).keyletWindowPaper()
            }
        }
        // One minimum for every phase. It is the window's minimum too (`windowResizability`), so it must fit all three
        // columns: a smaller one here let the window shrink while the vault inside kept its width and was cut off.
        .frame(minWidth: VaultWindowLayout.minWidth, minHeight: VaultWindowLayout.minHeight)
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

/// The vault window's smallest size and the column widths it is made of. Pure, so the sums are tested.
nonisolated enum VaultWindowLayout {
    static let listMinWidth: CGFloat = 280
    static let listIdealWidth: CGFloat = 330
    static let listMaxWidth: CGFloat = 480
    static let detailMinWidth: CGFloat = 340
    /// The sidebar and list at their usual widths plus the narrowest detail, with room for the dividers.
    static let minWidth: CGFloat = 900
    static let minHeight: CGFloat = 520
}

/// Which logins the Codes section lists: not in the Trash, and with a one-time code.
enum CodesSection {
    static func filter(_ items: [ItemSummary]) -> [ItemSummary] {
        items.filter { $0.hasTotp && !$0.trashed }
    }
}

#if os(macOS)
/// What the vault window has selected, published to the menu bar commands (Item menu) with `focusedSceneValue`.
public struct SelectedVaultItem {
    public let id: String
    public let kind: ItemKind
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
}

/// The three columns: what to list, the list, the open item.
private struct VaultBrowser: View {
    let model: AppModel
    @State private var scope = ListScope.filter(.all)
    @State private var selection: String?
    /// Whether "Empty Trash…" asked for the master password (the Trash held logins when it was chosen).
    @State private var emptyTrashNeedsPassword = false
    @State private var query = ""
    @State private var hits: [ItemSummary]?
    @FocusState private var searchFocused: Bool
    @State private var ticker = CodeTicker()
    /// The checkbox mode of the list (#29).
    @State private var bulk = BulkSelection()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// The window's height, so sheets are never taller than the window that presents them.
    @State private var windowHeight: CGFloat = 580
    @State private var columns = NavigationSplitViewVisibility.all

    /// Leading edge of the content toolbar on the Mac (next to the sidebar toggle, as before).
    private static let actionPlacement = ToolbarItemPlacement.navigation

    private var sheetHeight: CGFloat { min(580, max(320, windowHeight - 48)) }

    private var listed: [ItemSummary] { scope.items(live: model.items, trashed: model.trashedItems, hits: hits) }

    private var showingTrash: Bool { scope == .trash }

    private var trashIsEmpty: Bool { model.trashedItems.isEmpty && model.trashedCollections.isEmpty }

    private var searching: Bool { hits != nil }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView(columnVisibility: $columns) {
            VaultSidebar(model: model, scope: $scope)
                .toolbar(removing: .sidebarToggle)
                .navigationSplitViewColumnWidth(
                    min: SidebarSnap.minWidth, ideal: SidebarSnap.defaultWidth, max: SidebarSnap.maxWidth)
        } content: {
            listColumn
                .navigationSplitViewColumnWidth(
                    min: VaultWindowLayout.listMinWidth, ideal: VaultWindowLayout.listIdealWidth,
                    max: VaultWindowLayout.listMaxWidth)
        } detail: {
            detailColumn
                .navigationSplitViewColumnWidth(min: VaultWindowLayout.detailMinWidth, ideal: 480)
        }
        .navigationSplitViewStyle(.balanced)
        // Window-level actions sit in the window toolbar, not in a column's. A toolbar declared inside the sidebar
        // column is laid out against the sidebar's trailing edge, so while the column animates open or closed AppKit
        // re-lays out and re-renders every item (and its glass) on each frame (the #11 stutter).
        .toolbar {
            ToolbarItem(placement: Self.actionPlacement) {
                VaultToolbarCluster(leading: newMenu, actions: toolbarActions)
            }
            .sharedBackgroundVisibility(.hidden)
        }
        // No title in the toolbar: with the sidebar hidden it ran into the list/detail divider (the sync status it
        // carried as a subtitle is at the foot of the sidebar now). The window keeps its title for the Window menu.
        .toolbar(removing: .title)
        .sidebarSnapping()
        .fixedSidebarToggle($columns)
        // Esc with an item open closes it (back to "Select an item"). A sheet (the editor) takes Esc first, and the
        // search field uses it to clear itself before it gets here.
        .onExitCommand {
            if model.addDeviceRequested { model.cancelAddDevice() }
            else if model.devicesPageRequested { model.devicesPageRequested = false }
            else if bulk.isActive { endBulk(animated: false) }
            else if selection != nil { selection = nil }
        }
        .focusedSceneValue(\.selectedVaultItem, selectedItem)
        .focusedSceneValue(\.vaultScope, $scope)
        // Deleting logins for good needs the master password (ADR 0010 R2); a Trash of only collections does not. Which
        // one is decided when "Empty Trash…" is chosen, so the refresh after it can't flip the other dialog open.
        .onChange(of: model.emptyTrashRequested) {
            if model.emptyTrashRequested { emptyTrashNeedsPassword = !model.trashedItems.isEmpty }
        }
        .sheet(isPresented: Binding(
            get: { model.emptyTrashRequested && emptyTrashNeedsPassword },
            set: { if !$0 { model.emptyTrashRequested = false } })
        ) {
            PasswordConfirmSheet(
                model: model,
                request: PasswordConfirmRequest(kind: .emptyTrash(
                    items: model.trashedItems.count, collections: model.trashedCollections.count)),
                cancel: { model.emptyTrashRequested = false }
            ) {
                model.emptyTrashRequested = false
                selection = nil
            }
            .tint(KeyletTokens.Colors.lining)
        }
        .confirmationDialog("Empty the Trash?", isPresented: Binding(
            get: { model.emptyTrashRequested && !emptyTrashNeedsPassword },
            set: { if !$0 { model.emptyTrashRequested = false } })
        ) {
            Button("Empty Trash", role: .destructive) {
                Task { await model.emptyTrash(password: nil); selection = nil }
            }
        } message: {
            Text(AccountHistory.emptyTrashBody(items: 0, collections: model.trashedCollections.count))
        }
        .sheet(item: $model.editorRequest) { request in
            VStack(alignment: .leading, spacing: 0) {
                Text(ItemEditorRouter.title(for: request, in: model))
                    .keyletType(KeyletTokens.Typography.headline)
                    .padding(.horizontal, KeyletTokens.Spacing.lg)
                    .padding(.top, KeyletTokens.Spacing.lg)
                    .padding(.bottom, KeyletTokens.Spacing.sm)
                ItemEditorRouter(model: model, request: request) { model.editorRequest = nil }
            }
            .frame(width: 440, height: sheetHeight)
        }
        .sheet(item: $model.collectionEditorRequest) { request in
            CollectionEditorView(model: model, request: request) { model.collectionEditorRequest = nil }
                .frame(width: 400, height: min(520, sheetHeight))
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
        .sheet(isPresented: $model.exportRequested) {
            ExportView(model: model) { model.exportRequested = false }
                .frame(width: 460, height: min(620, sheetHeight + 40))
        }
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { windowHeight = $0 }
        .onAppear { model.revealRequest = nil }
        .onChange(of: query) { runSearch() }
        .onChange(of: scope) {
            model.devicesPageRequested = false
            endBulk(animated: false)
            // A selection that the new list still has stays open (a collection that holds it, All Items).
            if let selection, !(listed.map(\.id) + model.trashedCollections.map(\.id)).contains(selection) { self.selection = nil }
        }
        .onChange(of: selection) { _, new in if new != nil { model.devicesPageRequested = false } }
        // Leaving the page closes an Add a device in progress (and its open network).
        .onChange(of: model.devicesPageRequested) { _, shown in
            if shown { selection = nil } else { model.endAddDevice() }
        }
        // Rows that leave the list (a search, a sync, a trash) leave the selection too.
        .onChange(of: listed.map(\.id)) { bulk.prune(keeping: listed.map(\.id)) }
        .onChange(of: model.findTick) { searchFocused = true }
        // A new item opens: its detail is the proof it was saved (an SSH key shows its public key and fingerprint).
        .onChange(of: model.revealRequest) { _, id in reveal(id) }
        // A collection that goes away (trashed here or on another device) takes its view with it.
        .onChange(of: model.liveCollections.map(\.id)) { _, ids in
            if case .collection(let id) = scope, !ids.contains(id) { scope = .filter(.all) }
        }
    }

    // MARK: Toolbar

    /// The glass cluster's buttons after "+", in order. Edit Collection and Empty Trash come and go with the scope.
    private var toolbarActions: [VaultToolbarAction] {
        var list: [VaultToolbarAction] = []
        if case .collection(let id) = scope {
            list.append(VaultToolbarAction(
                id: "editCollection", title: "Edit Collection", symbol: "pencil",
                help: "Edit this collection's name, icon and colour", enabled: model.canEdit
            ) { model.collectionEditorRequest = .edit(id) })
        }
        list.append(VaultToolbarAction(
            id: "devices", title: "Devices and Recovery Kit", symbol: "laptopcomputer.and.iphone",
            help: "Devices and Recovery Kit (⌘4)") { model.devicesPageRequested.toggle() })
        list.append(VaultToolbarAction(
            id: "generator", title: "Password Generator…", symbol: "dice",
            help: "Password Generator (⌥⌘G)") { model.generatorRequested = true })
        if showingTrash && !trashIsEmpty {
            list.append(VaultToolbarAction(
                id: "emptyTrash", title: "Empty Trash…", symbol: "trash.slash",
                help: "Delete everything in the Trash forever", enabled: model.canEdit
            ) { model.emptyTrashRequested = true })
        }
        list.append(VaultToolbarAction(
            id: "lock", title: "Lock Keylet", symbol: "lock", help: "Lock Keylet (⌘L)") { model.lock() })
        return list
    }

    /// The "+" menu: one entry per kind, then a collection.
    private var newMenu: some View {
        Menu {
            ForEach(ItemKind.creatable, id: \.self) { kind in
                Button { model.editorRequest = kind == .login ? .new : .newKind(kind) } label: {
                    Label(kind.singular, systemImage: kind.symbolName)
                }
                .accessibilityIdentifier("new.\(kind.singular)")
            }
            Divider()
            Button { model.collectionEditorRequest = .new } label: { Label("Collection", systemImage: "folder.badge.plus") }
                .accessibilityIdentifier("new.collection")
        } label: {
            Image(systemName: "plus")
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(model.canEdit ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
                .frame(width: 38, height: 34)
                .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(GlassPressStyle())
        .menuIndicator(.hidden)
        .accessibilityLabel("New")
        .help("New item or collection")
        .disabled(!model.canEdit)
        .accessibilityIdentifier("toolbar.new")
    }

    // MARK: Columns

    private var listColumn: some View {
        // A real container, not a Group: with a Group, going between a list and "No matches" rebuilt the search bar
        // attached below, and the search field lost the keyboard while typing.
        ZStack {
            if showingTrash { trashList }
            else if listed.isEmpty { emptyList }
            else if scope == .codes { codesList }
            else { itemList }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .safeAreaBar(edge: .top, spacing: 0) {
            VStack(spacing: KeyletTokens.Spacing.sm) {
                VaultSearchBar(query: $query, focused: $searchFocused, moveToList: selectFirstRow)
                if !model.canEdit { ReadOnlyBanner() }
                if model.hasProtectionWarnings { VaultProtectionPanel(model: model, warningsOnly: true) }
                if let notice = model.newTypesNotice {
                    NewTypesBanner(notice: notice) { model.newTypesNotice = nil }
                }
            }
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .padding(.top, KeyletTokens.Spacing.sm)
            .padding(.bottom, KeyletTokens.Spacing.sm)
        }
        // Rows blur and fade as they scroll under the search field and the window's buttons.
        .scrollEdgeEffectStyle(.soft, for: .top)
        .safeAreaBar(edge: .bottom, spacing: 0) {
            if bulk.isActive && scope.allowsBulk {
                BulkActionBar(
                    count: bulk.count, allFavourite: allCheckedAreFavourite, canEdit: model.canEdit,
                    collections: model.liveCollections, membership: { membership(of: $0) },
                    favourite: { applyFavourite() }, trash: { trashChecked() },
                    toggleCollection: { toggleCollection($0) },
                    newCollection: { model.collectionEditorRequest = .new }, done: { endBulk(animated: true) })
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
            }
        }
    }

    @ViewBuilder private var emptyList: some View {
        switch scope {
        case .codes:
            ContentUnavailableView(
                searching ? "No matches" : "No one-time codes", systemImage: "clock",
                description: Text(searching ? "Try a different search." : "Logins with a one-time code show up here."))
        case .collection:
            ContentUnavailableView(
                searching ? "No matches" : "This collection is empty", systemImage: scope.symbolName,
                description: Text(searching ? "Try a different search." : "Drag items onto it in the sidebar, or choose Add to… on a selection."))
        case .filter(let f):
            ContentUnavailableView(
                searching ? "No matches" : f.emptyTitle, systemImage: f.symbolName,
                description: Text(searching ? "Try a different search." : f.emptyHint))
        case .trash:
            EmptyView()
        }
    }

    private var codesList: some View {
        List(listed, id: \.id, selection: $selection) { item in
            CodeListRow(model: model, item: item, code: ticker.codes[item.id])
        }
        .listStyle(.inset)
        .accessibilityLabel("Codes")
        .liveCodes(ticker, ids: listed.map(\.id), model: model)
    }

    private var itemList: some View {
        ScrollViewReader { proxy in
            List(listed, id: \.id, selection: $selection) { item in
                VaultRow(
                    item: item, selected: selection == item.id, rowSelection: rowSelection(for: item),
                    dragIDs: model.canEdit ? dragIDs(for: item) : nil)
                    .id(item.id)
            }
            .listStyle(.inset)
            .accessibilityLabel("Items")
            // Leaving a search keeps the item that was picked in it, and brings its row into view in the full list.
            .onChange(of: searching) { _, now in
                guard !now, let selection else { return }
                DispatchQueue.main.async { proxy.scrollTo(selection, anchor: .center) }
            }
        }
        // ⌘A while the checkbox mode is on (the search field keeps its own ⌘A).
        .onKeyPress("a", phases: .down) { press in
            guard bulk.isActive, press.modifiers == .command else { return .ignored }
            bulk.selectAll(listed.map(\.id))
            return .handled
        }
    }

    /// The Trash: collections that were trashed (their items stay where they are), then items.
    @ViewBuilder private var trashList: some View {
        if trashIsEmpty {
            ContentUnavailableView(
                "Trash is empty", systemImage: "trash",
                description: Text("Items and collections you remove wait here."))
        } else {
            List(selection: $selection) {
                if !model.trashedCollections.isEmpty {
                    Section("Collections") {
                        ForEach(model.trashedCollections, id: \.id) { collection in
                            TrashedCollectionRow(collection: collection).tag(collection.id)
                        }
                    }
                }
                if !model.trashedItems.isEmpty {
                    Section("Items") {
                        ForEach(model.trashedItems, id: \.id) { item in
                            VaultRow(item: item, selected: selection == item.id, rowSelection: nil, dragIDs: nil)
                        }
                    }
                }
            }
            .listStyle(.inset)
            .accessibilityLabel("Trash")
        }
    }

    @ViewBuilder private var detailColumn: some View {
        if model.devicesPageRequested {
            DevicesView(model: model, page: true)
        } else if let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) {
            ItemDetailView(model: model, item: item) { selection = nil }
        } else if let id = selection, let collection = model.trashedCollections.first(where: { $0.id == id }) {
            TrashedCollectionDetail(model: model, collection: collection) { selection = nil }
        } else if showingTrash && trashIsEmpty {
            ContentUnavailableView("Nothing to restore", systemImage: "trash")
        } else {
            ContentUnavailableView("Select an item", systemImage: "key.viewfinder")
        }
    }

    // MARK: Selection and bulk actions

    private func rowSelection(for item: ItemSummary) -> RowSelection? {
        guard scope.allowsBulk else { return nil }
        return RowSelection(active: bulk.isActive, checked: bulk.contains(item.id)) { extend in
            withAnimation(reduceMotion ? nil : .keylet(0.18)) {
                if extend { bulk.extend(to: item.id, in: listed.map(\.id)) } else { bulk.toggle(item.id) }
            }
        }
    }

    /// What a drag of this row carries: every checked row when this one is checked, else just this one.
    private func dragIDs(for item: ItemSummary) -> [String] {
        bulk.isActive && bulk.contains(item.id) ? checkedItems.map(\.id) : [item.id]
    }

    private var checkedItems: [ItemSummary] { listed.filter { bulk.contains($0.id) } }
    private var allCheckedAreFavourite: Bool { !checkedItems.isEmpty && checkedItems.allSatisfy(\.favorite) }

    private func membership(of collectionID: String) -> MembershipState {
        CollectionMembership.state(of: collectionID, in: checkedItems)
    }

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

    /// "Add to…": a collection every checked item is in is taken off all of them; otherwise it is added to the rest.
    private func toggleCollection(_ collectionID: String) {
        let items = checkedItems
        let change = CollectionMembership.toggle(collectionID, for: items)
        let ids = items.map(\.id)
        Task { await model.setCollections(ids: ids, add: change.add, remove: change.remove) }
    }

    private var selectedItem: SelectedVaultItem? {
        guard let id = selection, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) else { return nil }
        return SelectedVaultItem(
            id: id, kind: item.kind, trashed: item.trashed, editingText: searchFocused,
            moveToTrash: { Task { await model.trash(id: id); selection = nil } },
            restore: { Task { await model.restore(id: id); selection = nil } })
    }

    private func reveal(_ id: String?) {
        guard let id else { return }
        model.revealRequest = nil
        guard let item = model.items.first(where: { $0.id == id }) else { return }
        query = ""
        hits = nil
        if !scope.items(live: model.items, trashed: model.trashedItems).contains(where: { $0.id == item.id }) {
            scope = .filter(.all)
        }
        selection = id
    }

    /// ↓ in the search field: open the first row and hand the keyboard to the list.
    private func selectFirstRow() {
        guard let first = listed.first else { return }
        selection = first.id
        searchFocused = false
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

/// A list row. Selection is the system's selection; hovering a row that isn't selected shows the vibrant fill, the
/// same hover the Pocket's rows have. A row can be dragged onto a collection in the sidebar.
private struct VaultRow: View {
    let item: ItemSummary
    let selected: Bool
    var rowSelection: RowSelection?
    /// The ids a drag of this row carries; nil when the row can't be dragged (the Trash, a read-only vault).
    var dragIDs: [String]?
    @State private var hovering = false

    var body: some View {
        let checked = rowSelection?.checked == true
        ItemRow(item: item, selection: rowSelection)
            .tag(item.id)
            // The hover fill is drawn by the row's own content. Changing `listRowBackground` makes AppKit rebuild the
            // row view, and while scrolling every row that passes under the pointer changed it (#11 scroll lag).
            .background {
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous)
                    .fill(KeyletFill())
                    .opacity(hovering && !selected && !checked ? 1 : 0)
                    .padding(.horizontal, -KeyletTokens.Spacing.sm)
                    .padding(.vertical, -2)
                    .allowsHitTesting(false)
            }
            .onHover { inside in if hovering != inside { hovering = inside } }
            // Checked rows keep the stronger fill (it changes only when a box is ticked).
            .listRowBackground(
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous)
                    .fill(KeyletFill(strong: true))
                    .opacity(checked ? 1 : 0)
                    .padding(.horizontal, KeyletTokens.Spacing.xs))
            .modifier(OptionalDrag(ids: dragIDs))
    }
}

private struct OptionalDrag: ViewModifier {
    let ids: [String]?

    func body(content: Content) -> some View {
        if let ids { content.draggable(DraggedItems(ids: ids)) } else { content }
    }
}

/// A row of the Trash's Collections section.
private struct TrashedCollectionRow: View {
    let collection: CollectionRecord

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            CollectionGlyph(icon: collection.icon, color: collection.color, size: 16)
                .frame(width: KeyletMetrics.rowMonogram, height: KeyletMetrics.rowMonogram)
                .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
            VStack(alignment: .leading, spacing: 1) {
                Text(collection.name).keyletType(KeyletTokens.Typography.title).lineLimit(1)
                Text("Collection · \(collection.itemCount) \(collection.itemCount == 1 ? "item" : "items")")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            }
            Spacer(minLength: 0)
        }
        .frame(minHeight: ItemRowLayout.minHeight)
        .accessibilityElement(children: .combine)
    }
}

/// The detail of a collection in the Trash: restoring it groups its items again; deleting it forever leaves them be.
private struct TrashedCollectionDetail: View {
    let model: AppModel
    let collection: CollectionRecord
    let onGone: () -> Void
    @State private var confirmDelete = false

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.lg) {
            HStack(spacing: KeyletTokens.Spacing.md) {
                CollectionGlyph(icon: collection.icon, color: collection.color, size: 22)
                    .frame(width: 44, height: 44)
                    .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(collection.name).keyletType(KeyletTokens.Typography.headline)
                    Text("Collection in the Trash").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                }
            }
            Text("Its items weren't touched: they're still in your vault. Restore the collection to group them again, or delete it forever and they stay where they are, ungrouped.")
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Restore", systemImage: "arrow.uturn.backward") {
                    Task { await model.restoreCollection(id: collection.id); onGone() }
                }
                .keyletPrimaryButton()
                .disabled(!model.canEdit)
                .accessibilityIdentifier("collection.restore")
                Button("Delete Forever…", systemImage: "trash", role: .destructive) { confirmDelete = true }
                    .buttonStyle(KeyletButtonStyle())
                    .foregroundStyle(KeyletTokens.Colors.danger)
                    .disabled(!model.canEdit)
            }
            Spacer(minLength: 0)
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: 520, maxHeight: .infinity, alignment: .topLeading)
        .confirmationDialog("Delete this collection forever?", isPresented: $confirmDelete) {
            Button("Delete Forever", role: .destructive) {
                Task { await model.deleteCollectionForever(id: collection.id); onGone() }
            }
        } message: {
            Text("The items in it stay. This can't be undone.")
        }
    }
}

/// The bar at the bottom of the list while rows are checked: how many, Add to…, Favourite, Move to Trash, Done.
/// (Export of a subset isn't supported by the core, so it isn't offered here.)
private struct BulkActionBar: View {
    let count: Int
    let allFavourite: Bool
    let canEdit: Bool
    let collections: [CollectionRecord]
    let membership: (String) -> MembershipState
    let favourite: () -> Void
    let trash: () -> Void
    let toggleCollection: (String) -> Void
    let newCollection: () -> Void
    let done: () -> Void

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Text(count == 0 ? "None selected" : "\(count) selected")
                .keyletType(KeyletTokens.Typography.title)
                .monospacedDigit()
                .lineLimit(1)
                .accessibilityIdentifier("bulk.count")
            Spacer(minLength: 0)
            addToMenu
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

    /// "Add to…": a check means every selected item is in the collection, a dash that some are.
    private var addToMenu: some View {
        Menu {
            if collections.isEmpty {
                Text("No collections yet")
            } else {
                ForEach(collections, id: \.id) { collection in
                    let state = membership(collection.id)
                    Button { toggleCollection(collection.id) } label: {
                        Label(collection.name, systemImage: state == .all ? "checkmark" : (state == .some ? "minus" : CollectionStyle.icon(for: collection.icon).symbol))
                    }
                    .accessibilityValue(state == .all ? "All selected items" : (state == .some ? "Some selected items" : "None"))
                }
            }
            Divider()
            Button("New Collection…", systemImage: "folder.badge.plus", action: newCollection)
        } label: {
            Image(systemName: "folder.badge.plus")
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(KeyletIconButtonStyle())
        .disabled(count == 0 || !canEdit)
        .help("Add to a collection")
        .accessibilityLabel("Add to Collection")
        .accessibilityIdentifier("bulk.addTo")
    }
}
#endif
