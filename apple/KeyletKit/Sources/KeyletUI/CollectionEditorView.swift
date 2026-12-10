import SwiftUI
import KeyletKit

/// Make or change a collection: its name, icon and colour (ADR 0011 §5.1).
struct CollectionEditorView: View {
    let model: AppModel
    let request: CollectionEditorRequest
    let onDone: () -> Void

    @State private var name = ""
    @State private var icon = CollectionStyle.defaultIcon
    @State private var color = CollectionStyle.defaultColor
    @State private var loaded = false
    @State private var saving = false
    @State private var error: String?
    @State private var confirmTrash = false
    @FocusState private var nameFocused: Bool

    private var editingID: String? { if case .edit(let id) = request { id } else { nil } }
    private var canSave: Bool { loaded && CollectionName.isValid(name) && !saving }

    private let columns = [GridItem(.adaptive(minimum: 36, maximum: 36), spacing: 6)]

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(editingID == nil ? "New collection" : "Edit collection")
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
            preview
            EditorFormField(
                title: "Name", focused: nameFocused,
                footer: name.count > CollectionName.maxLength ? "A name can have up to 64 characters." : nil, footerTone: .error) {
                TextField("e.g. Work", text: $name)
                    .focused($nameFocused)
                    .onSubmit { if canSave { save() } }
                    .accessibilityIdentifier("collection.name")
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Icon").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                    .accessibilityHidden(true)
                LazyVGrid(columns: columns, alignment: .leading, spacing: 6) {
                    ForEach(CollectionStyle.icons, id: \.key) { item in iconButton(item) }
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Colour").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                    .accessibilityHidden(true)
                HStack(spacing: 8) {
                    ForEach(CollectionStyle.colors, id: \.key) { hue in colourButton(hue) }
                }
            }
            if let error {
                Text(error).foregroundStyle(KeyletTokens.Colors.danger).keyletType(KeyletTokens.Typography.body)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if editingID != nil {
                Text("Moving a collection to the Trash doesn't touch its items. Restore it from the Trash and they're grouped again.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                Button("Move to Trash", systemImage: "trash", role: .destructive) { confirmTrash = true }
                    .buttonStyle(KeyletButtonStyle())
                    .foregroundStyle(KeyletTokens.Colors.danger)
            }
            Spacer(minLength: 0)
            HStack {
                Button("Cancel", action: onDone)
                    .buttonStyle(KeyletButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Spacer()
                Button(saving ? "Saving…" : "Save", action: save)
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
                    .accessibilityIdentifier("collection.save")
            }
        }
        .padding(KeyletTokens.Spacing.lg)
        .background(KeyletTokens.Colors.paper)
        .confirmationDialog("Move this collection to the Trash?", isPresented: $confirmTrash) {
            Button("Move to Trash", role: .destructive) {
                if let id = editingID { Task { await model.trashCollection(id: id); onDone() } }
            }
        } message: {
            Text("The items in it stay where they are.")
        }
        .task { load() }
    }

    private var preview: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            CollectionGlyph(icon: icon, color: color, size: 22)
                .frame(width: 40, height: 40)
                .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
            Text(CollectionName.trimmed(name).isEmpty ? "Collection" : CollectionName.trimmed(name))
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(CollectionName.trimmed(name).isEmpty ? AnyShapeStyle(KeyletInk2()) : AnyShapeStyle(KeyletTokens.Colors.ink))
                .lineLimit(1)
            Spacer(minLength: 0)
        }
        .accessibilityHidden(true)
    }

    private func iconButton(_ item: CollectionStyle.Icon) -> some View {
        let on = CollectionStyle.icon(for: icon).key == item.key
        return Button { icon = item.key; Haptics.play(.toggle) } label: {
            Image(systemName: item.symbol)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(on ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
                .frame(width: 36, height: 32)
                .background(RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous).fill(KeyletFill(strong: on)))
                .overlay {
                    if on { RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous).strokeBorder(KeyletTokens.Colors.ink, lineWidth: 1.5) }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(item.label)
        .accessibilityAddTraits(on ? .isSelected : [])
        .help(item.label)
    }

    private func colourButton(_ hue: CollectionStyle.Hue) -> some View {
        let on = CollectionStyle.colorKey(for: color) == hue.key
        return Button { color = hue.key; Haptics.play(.toggle) } label: {
            Circle().fill(CollectionHue.color(hue.key))
                .frame(width: 22, height: 22)
                .overlay {
                    if on { Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).foregroundStyle(KeyletTokens.Monogram.text) }
                }
                .padding(3)
                .overlay { if on { Circle().strokeBorder(KeyletTokens.Colors.ink, lineWidth: 1.5) } }
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(hue.label)
        .accessibilityAddTraits(on ? .isSelected : [])
        .help(hue.label)
    }

    private func load() {
        guard !loaded else { return }
        if let id = editingID, let c = model.collection(id: id) {
            name = c.name
            icon = CollectionStyle.icon(for: c.icon).key
            color = CollectionStyle.colorKey(for: c.color)
        }
        loaded = true
        nameFocused = true
    }

    private func save() {
        guard canSave else { return }
        saving = true
        Task {
            let ok: Bool
            if let id = editingID { ok = await model.updateCollection(id: id, name: name, icon: icon, color: color) }
            else { ok = await model.createCollection(name: name, icon: icon, color: color) != nil }
            saving = false
            if ok { onDone() } else { error = model.errorMessage }
        }
    }
}
