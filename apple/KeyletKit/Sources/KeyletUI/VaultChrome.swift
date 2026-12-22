#if os(macOS)
import SwiftUI
import KeyletKit

// The vault window's own chrome: the search bar over the list, the glass cluster of toolbar actions, and the sync
// status under the sidebar. Built here rather than from `.searchable` and plain toolbar items so the search spans
// its column, has no focus ring, and every control morphs as Liquid Glass when it appears or goes.

/// A button inside a glass shape: no hover highlight (the glass is the control), a soft spring on press.
struct GlassPressStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .contentShape(Rectangle())
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.86 : 1)
            .opacity(configuration.isPressed ? 0.7 : 1)
            .animation(reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.62), value: configuration.isPressed)
    }
}

/// The search bar at the top of the list column. A glass capsule as wide as the column; while it has focus or text
/// a round clear button flows out of it (and back in), the way iOS search fields do.
struct VaultSearchBar: View {
    @Binding var query: String
    var focused: FocusState<Bool>.Binding
    /// ↓ in the field: move to the list (select its first row).
    var moveToList: () -> Void
    @Namespace private var glass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var active: Bool { focused.wrappedValue || !query.isEmpty }

    var body: some View {
        GlassEffectContainer(spacing: KeyletTokens.Spacing.sm) {
            HStack(spacing: KeyletTokens.Spacing.sm) {
                field
                    .glassEffect(.regular.tint(active ? KeyletTokens.Colors.ink.opacity(0.05) : nil), in: Capsule())
                    .glassEffectID("search", in: glass)
                if active {
                    Button(action: clear) {
                        Image(systemName: "xmark")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(KeyletInk2())
                            .frame(width: 34, height: 34)
                    }
                    .buttonStyle(GlassPressStyle())
                    .glassEffect(.regular, in: Circle())
                    .glassEffectID("clear", in: glass)
                    .help(query.isEmpty ? "Done" : "Clear search")
                    .accessibilityLabel(query.isEmpty ? "Done searching" : "Clear search")
                    .accessibilityIdentifier("search.clear")
                }
            }
        }
        .animation(reduceMotion ? nil : .spring(response: 0.38, dampingFraction: 0.78), value: active)
    }

    private var field: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            TextField("Search", text: $query)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused(focused)
                .focusEffectDisabled()
                .onKeyPress(.escape) {
                    guard active else { return .ignored }
                    clear()
                    return .handled
                }
                .onKeyPress(.downArrow) {
                    moveToList()
                    return .handled
                }
                .accessibilityLabel("Search")
                .accessibilityIdentifier("search.field")
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .frame(height: 34)
        .contentShape(Capsule())
        .onTapGesture { focused.wrappedValue = true }
    }

    /// Esc or the round button: clear the text, or leave the field when it is already empty.
    private func clear() {
        if query.isEmpty { focused.wrappedValue = false } else { query = "" }
    }
}

/// One toolbar action in the glass cluster.
struct VaultToolbarAction: Identifiable {
    let id: String
    let title: String
    let symbol: String
    let help: String
    var enabled = true
    let run: () -> Void
}

/// Toolbar actions as one glass capsule. Actions that come and go (Edit Collection, Empty Trash, an item's Edit and
/// Move to Trash) flow in and out of it as Liquid Glass. No hover highlight: the system toolbar's hover fill is hidden
/// with the shared background.
struct VaultToolbarCluster<Leading: View>: View {
    var leading: Leading?
    let actions: [VaultToolbarAction]
    /// Flow the actions in when the cluster first appears (the detail's buttons, when an item is picked).
    var animateIn = false
    @State private var shown = false
    @Namespace private var glass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var visible: [VaultToolbarAction] { !animateIn || shown ? actions : [] }

    var body: some View {
        // The glass sits behind the buttons, not on them: united glass gives every button in it the first one's
        // name, so VoiceOver read Move to Trash as "Edit".
        GlassEffectContainer(spacing: 0) {
            HStack(spacing: 0) {
                if leading != nil { glassCell("leading") }
                ForEach(visible) { glassCell($0.id) }
            }
        }
        .accessibilityHidden(true)
        .overlay {
            HStack(spacing: 0) {
                if let leading { leading.frame(width: 38, height: 34) }
                ForEach(visible) { action in
                    Button(action: action.run) {
                        Image(systemName: action.symbol)
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(action.enabled ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
                            .frame(width: 38, height: 34)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(GlassPressStyle())
                    .disabled(!action.enabled)
                    .help(action.help)
                    .accessibilityLabel(action.title)
                    .accessibilityIdentifier("toolbar.\(action.id)")
                }
            }
            // Its own named group: without one, a toolbar item that starts with a button gives every button in it
            // that first one's name.
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Actions")
        }
        .padding(.horizontal, 4)
        .animation(reduceMotion ? nil : .spring(response: 0.4, dampingFraction: 0.8), value: visible.map(\.id))
        .onAppear { shown = true }
    }

    private func glassCell(_ id: String) -> some View {
        Color.clear
            .frame(width: 38, height: 34)
            .glassEffect(.regular, in: Capsule())
            .glassEffectUnion(id: "cluster", namespace: glass)
            .glassEffectID(id, in: glass)
    }
}

extension VaultToolbarCluster where Leading == EmptyView {
    init(actions: [VaultToolbarAction], animateIn: Bool = false) {
        self.init(leading: nil, actions: actions, animateIn: animateIn)
    }
}

/// The sync status ("Synced 2 min ago") at the foot of the sidebar, only when sync is on. It used to be the window
/// subtitle, which ran into the column divider when the sidebar was hidden.
struct SyncStatusFooter: View {
    let model: AppModel
    @State private var clock = Date()

    var body: some View {
        Group {
            if let text = SyncStatusText.short(model.syncStatus, now: clock) {
                HStack(spacing: KeyletTokens.Spacing.xs) {
                    Image(systemName: "arrow.triangle.2.circlepath").accessibilityHidden(true)
                    Text(text).lineLimit(1).truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .padding(.horizontal, KeyletTokens.Spacing.md)
                .padding(.vertical, KeyletTokens.Spacing.sm)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("sidebar.syncStatus")
            }
        }
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                clock = .now
            }
        }
    }
}
#endif
