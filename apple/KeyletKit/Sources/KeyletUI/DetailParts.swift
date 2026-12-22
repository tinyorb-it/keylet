import SwiftUI
import KeyletKit

// Building blocks shared by every kind's detail view (DESIGN.md Main window › Detail): the field card's rows, the
// copy and reveal buttons, the collection chips and the toolbar that edits, trashes, restores and deletes.

/// One row of a detail card: Label-style caption over the value, trailing actions at the right.
struct DetailRowView<Value: View, Trailing: View>: View {
    let title: String
    /// With `spoken`, caption and value read as one element ("Username", value); without it the value keeps its own element.
    var spoken: Text?
    @ViewBuilder let value: Value
    @ViewBuilder let trailing: Trailing

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                    .accessibilityHidden(true)
                value
            }
            .modifier(DetailSpokenField(title: title, value: spoken))
            Spacer(minLength: 0)
            trailing
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill())
        .accessibilityElement(children: .contain)
    }
}

struct DetailSpokenField: ViewModifier {
    let title: String
    let value: Text?
    func body(content: Content) -> some View {
        if let value {
            let spoken = content.accessibilityElement(children: .ignore).accessibilityLabel(title).accessibilityValue(value)
            #if os(macOS)
            // Without a trait the Mac exposes this element with no role, which the accessibility audit rejects.
            spoken.accessibilityAddTraits(.isStaticText)
            #else
            spoken
            #endif
        } else {
            content
        }
    }
}

/// The icon button that copies `text` through the model (concealed clipboard, auto-clear) and morphs to a check.
struct DetailCopyButton: View {
    let model: AppModel
    let label: String
    let text: String
    @State private var flash = CopyFlash()

    var body: some View {
        Button { model.copyText(text); flash.fire(label) } label: {
            CopyIcon(copied: flash.isActive(label), animated: flash.animated)
        }
        .buttonStyle(KeyletIconButtonStyle())
        .accessibilityLabel("Copy \(label.lowercased())")
        .accessibilityValue(flash.isActive(label) ? "Copied" : "")
        .help("Copy \(label.lowercased())")
    }
}

/// A plain field: caption, value, copy.
struct DetailFieldRow: View {
    let model: AppModel
    let title: String
    let value: String
    /// What to copy when it is not what is shown (an expiry shown as "04 / 2029").
    var copyText: String?
    var monospaced = false
    var lineLimit: Int?

    var body: some View {
        DetailRowView(title: title, spoken: Text(verbatim: value)) {
            Text(value)
                .keyletType(KeyletTokens.Typography.body)
                .monospaced(monospaced)
                .lineLimit(lineLimit)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        } trailing: {
            DetailCopyButton(model: model, label: title, text: copyText ?? value)
        }
        .accessibilityIdentifier(ItemDetailIDs.selectableRow)
    }
}

/// A secret field: masked with a constant-length mask until revealed, reveal and copy. Closes when the app is no
/// longer active, and when the item changes.
struct DetailSecretRow: View {
    let model: AppModel
    let title: String
    let secret: String
    /// How the revealed value reads ("4242 4242 4242 4242" for a card number); copy always takes `secret`.
    var display: String?
    /// What shows while hidden. Always the same length, so the mask never reveals how long the secret is.
    var mask = String(repeating: "•", count: 12)
    @State private var revealed = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        DetailRowView(
            title: title,
            spoken: revealed ? Text(verbatim: secret).speechSpellsOutCharacters() : Text("Hidden")
        ) {
            Text(revealed ? secretAttributed(display ?? secret) : AttributedString(mask))
                .keyletType(KeyletTokens.Typography.secret)
                .textSelection(.enabled)
        } trailing: {
            HStack(spacing: 2) {
                Button { revealed.toggle(); Haptics.play(.toggle) } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
                    .help(revealed ? "Hide \(title.lowercased())" : "Show \(title.lowercased())")
                DetailCopyButton(model: model, label: title, text: secret)
            }
        }
        .accessibilityIdentifier(ItemDetailIDs.selectableRow)
        .onChange(of: scenePhase) { if scenePhase != .active { revealed = false } }
    }
}

/// The header of a detail pane: icon, name and one line under it.
struct DetailHeader: View {
    let item: ItemSummary
    var secondary: String?

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.lg) {
            ItemIcon(item: item, size: 56)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).keyletType(KeyletTokens.Typography.display)
                if let secondary, !secondary.isEmpty {
                    Text(secondary).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                }
            }
            Spacer()
        }
    }
}

/// The card that holds a detail's rows.
struct DetailCard<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        VStack(spacing: 1) { content }
            .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
    }
}

// MARK: - Collections of an item

/// The chips under a detail: every live collection, tapped to add or remove the item (several allowed).
struct CollectionChips: View {
    let model: AppModel
    let item: ItemSummary

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Collections").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityAddTraits(.isHeader)
            if model.liveCollections.isEmpty {
                Text("Collections group items without moving them. An item can be in several.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
            FlowLayout(spacing: KeyletTokens.Spacing.sm) {
                ForEach(model.liveCollections, id: \.id) { c in
                    chip(c)
                }
                Button { model.collectionEditorRequest = .new } label: {
                    Label("New Collection", systemImage: "plus")
                        .keyletType(KeyletTokens.Typography.body)
                        .padding(.horizontal, KeyletTokens.Spacing.md)
                        .frame(minHeight: 28)
                        .foregroundStyle(KeyletInk2())
                        .background(Capsule().strokeBorder(KeyletHairline(), style: StrokeStyle(lineWidth: 1, dash: [3, 3])))
                }
                .buttonStyle(.plain)
                .disabled(!model.canEdit)
                .help("Make a new collection")
            }
        }
    }

    private func chip(_ c: CollectionRecord) -> some View {
        let on = item.collections.contains(c.id)
        return Button {
            Haptics.play(.toggle)
            Task {
                if on { await model.setCollections(ids: [item.id], remove: [c.id]) }
                else { await model.setCollections(ids: [item.id], add: [c.id]) }
            }
        } label: {
            HStack(spacing: 6) {
                CollectionGlyph(icon: c.icon, color: c.color, size: 12)
                Text(c.name).keyletType(KeyletTokens.Typography.body).lineLimit(1)
                if on { Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).accessibilityHidden(true) }
            }
            .foregroundStyle(KeyletTokens.Colors.ink)
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .frame(minHeight: 28)
            .background(Capsule().fill(KeyletFill(strong: on)))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(!model.canEdit || item.trashed)
        .accessibilityLabel(c.name)
        .accessibilityValue(on ? "In this collection" : "Not in this collection")
        .accessibilityHint(on ? "Removes this item from the collection" : "Adds this item to the collection")
        .help(on ? "Remove from \(c.name)" : "Add to \(c.name)")
    }
}

/// Wraps its children onto as many lines as the width needs.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let arranged = arrange(width: bounds.width, subviews: subviews)
        for (subview, origin) in zip(subviews, arranged.origins) {
            subview.place(at: CGPoint(x: bounds.minX + origin.x, y: bounds.minY + origin.y), proposal: .unspecified)
        }
    }

    private func arrange(width: CGFloat, subviews: Subviews) -> (size: CGSize, origins: [CGPoint]) {
        var origins: [CGPoint] = []
        var x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, maxX: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            origins.append(CGPoint(x: x, y: y))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
            maxX = max(maxX, x - spacing)
        }
        return (CGSize(width: maxX, height: y + rowHeight), origins)
    }
}

// MARK: - Toolbar and dialogs

/// Edit, Move to Trash, Restore and Delete Forever for the open item, plus the one "Delete forever?" dialog. On the
/// Mac they sit in the window toolbar (HIG Toolbars); iOS draws its own buttons and asks through
/// `model.deleteForeverRequest`.
struct ItemDetailActions: ViewModifier {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    @State private var deleteRequest: PasswordConfirmRequest?

    func body(content: Content) -> some View {
        content
            .onChange(of: model.deleteForeverRequest) {
                if model.deleteForeverRequest?.id == item.id {
                    model.deleteForeverRequest = nil
                    if item.trashed && model.canEdit { askDelete() }
                }
            }
            #if os(macOS)
            .toolbar { toolbarActions }
            // The system's scroll-edge band under the toolbar is only as wide as the content column (520 pt), so it shows
            // as a darker inset rectangle that flickers when a toolbar button is hovered. The column starts below the
            // toolbar, so there is nothing to blend: no band.
            .scrollEdgeEffectHidden(true, for: .top)
            #endif
            // Deleting for good needs the master password (ADR 0010 R2): the prompt is the confirmation.
            .sheet(item: $deleteRequest) { request in
                PasswordConfirmSheet(model: model, request: request, cancel: { deleteRequest = nil }) {
                    deleteRequest = nil
                    onGone()
                }
                .tint(KeyletTokens.Colors.lining)
            }
    }

    private func askDelete() {
        deleteRequest = PasswordConfirmRequest(
            kind: .deleteItem(id: item.id, kindName: item.kind.singular.lowercased()))
    }

    #if os(macOS)
    @ToolbarContentBuilder private var toolbarActions: some ToolbarContent {
        // Pushes the item's buttons to the detail pane's trailing edge, away from the window's own.
        ToolbarSpacer(.flexible)
        ToolbarItem(placement: .primaryAction) {
            // `id` per item: picking another item flows its buttons in again.
            VaultToolbarCluster(actions: actions, animateIn: true).id(item.id)
        }
        .sharedBackgroundVisibility(.hidden)
    }

    private var actions: [VaultToolbarAction] {
        let what = item.kind.singular.lowercased()
        if item.trashed {
            return [
                VaultToolbarAction(
                    id: "restore", title: "Restore", symbol: "arrow.uturn.backward",
                    help: "Restore this \(what)", enabled: model.canEdit
                ) { Task { await model.restore(id: item.id); onGone() } },
                VaultToolbarAction(
                    id: "deleteForever", title: "Delete Forever", symbol: "trash",
                    help: "Delete this \(what) forever", enabled: model.canEdit
                ) { askDelete() },
            ]
        }
        return [
            VaultToolbarAction(
                id: "edit", title: "Edit", symbol: "pencil", help: "Edit this \(what)", enabled: model.canEdit
            ) { model.editorRequest = .edit(item.id) },
            VaultToolbarAction(
                id: "moveToTrash", title: "Move to Trash", symbol: "trash",
                help: "Move this \(what) to the Trash", enabled: model.canEdit
            ) { Task { await model.trash(id: item.id); onGone() } },
        ]
    }
    #endif
}

/// UI-test handles. A row whose value is selectable text: on the Mac a hidden AppKit text view backs that value, which
/// the accessibility audit counts (see `MacAccessibilityAuditTests`).
enum ItemDetailIDs {
    static let selectableRow = "detail.selectableRow"
}
