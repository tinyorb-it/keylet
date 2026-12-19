#if os(macOS)
import SwiftUI
import KeyletKit

/// The first column of the vault window: what to list (every kind, Codes), the collections, and the Trash.
struct VaultSidebar: View {
    let model: AppModel
    @Binding var scope: ListScope
    /// The collection a drag is hovering over, for its highlight.
    @State private var dropTarget: String?

    private var selection: Binding<ListScope?> {
        Binding(get: { scope }, set: { if let new = $0 { scope = new } })
    }

    var body: some View {
        List(selection: selection) {
            Section {
                ForEach(VaultScopes.library, id: \.self) { entry in scopeRow(entry) }
            }
            Section {
                if model.liveCollections.isEmpty {
                    Text("Drag items here to group them.")
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2())
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("sidebar.collections.empty")
                } else {
                    ForEach(model.liveCollections, id: \.id) { collection in collectionRow(collection) }
                }
            } header: {
                HStack {
                    Text("Collections")
                    Spacer()
                    Button { model.collectionEditorRequest = .new } label: { Image(systemName: "plus") }
                        .buttonStyle(.borderless)
                        .disabled(!model.canEdit)
                        .help("New collection")
                        .accessibilityLabel("New Collection")
                        .accessibilityIdentifier("sidebar.newCollection")
                }
            }
            Section { scopeRow(.trash) }
        }
        .listStyle(.sidebar)
        .safeAreaBar(edge: .bottom, spacing: 0) { SyncStatusFooter(model: model) }
        .accessibilityIdentifier("sidebar")
    }

    private func scopeRow(_ entry: ListScope) -> some View {
        let count = entry.count(in: model)
        return HStack(spacing: KeyletTokens.Spacing.sm) {
            Label(entry.title(in: model), systemImage: entry.symbolName)
            Spacer(minLength: 0)
            if count > 0 { CountBadge(count: count) }
        }
        .tag(entry)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(entry.title(in: model)), \(count)")
        .accessibilityIdentifier("sidebar.\(identifier(for: entry))")
    }

    private func identifier(for entry: ListScope) -> String {
        switch entry {
        case .filter(let f): f.rawValue
        case .codes: "codes"
        case .collection(let id): "collection.\(id)"
        case .trash: "trash"
        }
    }

    private func collectionRow(_ collection: CollectionRecord) -> some View {
        let id = collection.id
        let targeted = dropTarget == id
        return HStack(spacing: KeyletTokens.Spacing.sm) {
            Label { Text(collection.name).lineLimit(1) } icon: {
                CollectionGlyph(icon: collection.icon, color: collection.color)
            }
            Spacer(minLength: 0)
            if collection.itemCount > 0 { CountBadge(count: Int(collection.itemCount)) }
        }
        .tag(ListScope.collection(id))
        .listRowBackground(
            RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous)
                .fill(KeyletFill(strong: true))
                .opacity(targeted ? 1 : 0)
                .padding(.horizontal, KeyletTokens.Spacing.xs))
        .draggable(DraggedCollection(id: id))
        .dropDestination(for: DraggedItems.self) { drops, _ in
            addDropped(drops.flatMap(\.ids), to: id)
        } isTargeted: { dropTarget = $0 ? id : (dropTarget == id ? nil : dropTarget) }
        .dropDestination(for: DraggedCollection.self) { drops, _ in
            guard model.canEdit, let dragged = drops.first else { return false }
            Task { await model.moveCollection(dragged.id, onto: id) }
            return true
        }
        .contextMenu {
            Button("Edit Collection…", systemImage: "pencil") { model.collectionEditorRequest = .edit(id) }
            Divider()
            Button("Move Up", systemImage: "arrow.up") { Task { await model.moveCollection(id, by: -1) } }
                .disabled(model.liveCollections.first?.id == id)
            Button("Move Down", systemImage: "arrow.down") { Task { await model.moveCollection(id, by: 1) } }
                .disabled(model.liveCollections.last?.id == id)
            Divider()
            Button("Move to Trash", systemImage: "trash", role: .destructive) { Task { await model.trashCollection(id: id) } }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(collection.name), \(collection.itemCount) \(collection.itemCount == 1 ? "item" : "items")")
        .accessibilityIdentifier("sidebar.collection.\(id)")
    }

    private func addDropped(_ ids: [String], to collectionID: String) -> Bool {
        guard model.canEdit, !ids.isEmpty else { return false }
        Task { await model.setCollections(ids: ids, add: [collectionID]) }
        return true
    }
}

/// The small count at the end of a sidebar row.
private struct CountBadge: View {
    let count: Int

    var body: some View {
        Text("\(count)")
            .keyletType(KeyletTokens.Typography.body)
            .monospacedDigit()
            .foregroundStyle(KeyletInk2())
            .accessibilityHidden(true)
    }
}
#endif
