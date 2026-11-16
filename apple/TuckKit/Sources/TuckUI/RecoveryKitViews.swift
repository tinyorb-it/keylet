import CoreImage.CIFilterBuiltins
import SwiftUI
import TuckKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

// MARK: - QR

/// The kit's QR code, made on this device with Core Image.
enum KitQRCode {
    /// Black modules on white, high error correction, scaled by whole pixels with nearest-neighbour so it stays crisp.
    static func image(for text: String, scale: CGFloat = 8) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "H"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.samplingNearest().transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        return CIContext().createCGImage(scaled, from: scaled.extent)
    }
}

private struct KitQRView: View {
    let kit: String
    let size: CGFloat

    var body: some View {
        if let image = KitQRCode.image(for: kit) {
            Image(decorative: image, scale: 1)
                .interpolation(.none)
                .resizable()
                .aspectRatio(1, contentMode: .fit)
                .frame(width: size, height: size)
                .padding(size * 0.1)
                .background(Color.white, in: RoundedRectangle(cornerRadius: TuckTokens.Radii.chip))
                .accessibilityLabel("QR code of the same Recovery Kit")
        }
    }
}

// MARK: - The kit on screen

/// The kit text in groups of four plus its QR. Not selectable and with no copy button, so it stays off the clipboard.
struct RecoveryKitCard: View {
    let kit: String

    private var groups: [String] { RecoveryKit.groups(kit) }

    private var font: Font {
        #if os(macOS)
        .system(size: 22, weight: .semibold, design: .monospaced)
        #else
        .system(.title2, design: .monospaced, weight: .semibold)
        #endif
    }

    var body: some View {
        VStack(spacing: TuckTokens.Spacing.lg) {
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 84), spacing: TuckTokens.Spacing.sm)],
                spacing: TuckTokens.Spacing.md
            ) {
                ForEach(Array(groups.enumerated()), id: \.offset) { index, group in
                    Text(group)
                        .font(font)
                        .tracking(1)
                        .textSelection(.disabled)
                        .accessibilityLabel(
                            "Group \(index + 1) of \(groups.count): "
                            + group.map(String.init).joined(separator: ", "))
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Recovery Kit")
            KitQRView(kit: RecoveryKit.formatted(kit), size: 120)
        }
        .frame(maxWidth: .infinity)
        .padding(TuckTokens.Spacing.lg)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
    }
}

// MARK: - Printing

/// The printable page: title, date, code, QR and three short instructions. Fixed black on white.
struct KitPrintPage: View {
    let kit: String
    let date: Date

    private var groups: [String] { RecoveryKit.groups(kit) }

    var body: some View {
        VStack(alignment: .leading, spacing: 28) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Tuck Recovery Kit").font(.system(size: 30, weight: .bold, design: .rounded))
                Text(date.formatted(date: .long, time: .omitted)).font(.system(size: 14))
            }
            VStack(alignment: .leading, spacing: 14) {
                ForEach(Array(stride(from: 0, to: groups.count, by: 4)), id: \.self) { start in
                    HStack(spacing: 22) {
                        ForEach(Array(groups[start..<min(start + 4, groups.count)].enumerated()), id: \.offset) { _, group in
                            Text(group).font(.system(size: 30, weight: .semibold, design: .monospaced))
                        }
                    }
                }
            }
            KitQRView(kit: RecoveryKit.formatted(kit), size: 190)
            VStack(alignment: .leading, spacing: 10) {
                Text("1.  Keep this somewhere safe and offline, like a drawer or a safe.")
                Text("2.  You'll need it only if you forget your master password.")
                Text("3.  Making a new kit in Tuck replaces this one, and this one stops working.")
            }
            .font(.system(size: 14))
            Spacer(minLength: 0)
        }
        .foregroundStyle(Color.black)
        .padding(56)
        .frame(width: 612, height: 792, alignment: .topLeading)
        .background(Color.white)
        .environment(\.colorScheme, .light)
    }
}

/// Opens the system print panel (PDF is in its menu) for the kit page.
enum KitPrinter {
    @MainActor static func present(kit: String) {
        let page = KitPrintPage(kit: kit, date: .now)
        #if os(macOS)
        let hosting = NSHostingView(rootView: page)
        hosting.frame = NSRect(x: 0, y: 0, width: 612, height: 792)
        hosting.appearance = NSAppearance(named: .aqua)
        hosting.layoutSubtreeIfNeeded()
        let info = (NSPrintInfo.shared.copy() as? NSPrintInfo) ?? NSPrintInfo()
        info.topMargin = 0
        info.bottomMargin = 0
        info.leftMargin = 0
        info.rightMargin = 0
        info.isHorizontallyCentered = true
        info.horizontalPagination = .fit
        info.verticalPagination = .fit
        let operation = NSPrintOperation(view: hosting, printInfo: info)
        operation.jobTitle = "Tuck Recovery Kit"
        operation.showsPrintPanel = true
        if let window = NSApp.keyWindow {
            operation.runModal(for: window, delegate: nil, didRun: nil, contextInfo: nil)
        } else {
            operation.run()
        }
        #else
        let renderer = ImageRenderer(content: page)
        renderer.proposedSize = ProposedViewSize(width: 612, height: 792)
        let pdf = NSMutableData()
        renderer.render { size, draw in
            var box = CGRect(origin: .zero, size: size)
            guard let consumer = CGDataConsumer(data: pdf as CFMutableData),
                  let context = CGContext(consumer: consumer, mediaBox: &box, nil) else { return }
            context.beginPDFPage(nil)
            draw(context)
            context.endPDFPage()
            context.closePDF()
        }
        let info = UIPrintInfo(dictionary: nil)
        info.outputType = .general
        info.jobName = "Tuck Recovery Kit"
        let controller = UIPrintInteractionController.shared
        controller.printInfo = info
        controller.printingItem = pdf as Data
        controller.present(animated: true)
        #endif
    }
}

// MARK: - The flow: show, then confirm

/// Shows a fresh kit, offers to print it, then asks for one group back before moving on.
/// The kit lives only in this view's inputs and state; nothing here stores it.
struct KitFlowView: View {
    let kit: String
    /// Called after the kit is confirmed, or after "I'll do this later".
    let onFinish: () -> Void

    private enum Step { case show, confirm }

    @State private var step = Step.show
    @State private var groupIndex: Int
    @State private var entry = ""
    @State private var confirmingSkip = false
    @FocusState private var entryFocused: Bool

    init(kit: String, onFinish: @escaping () -> Void) {
        self.kit = kit
        self.onFinish = onFinish
        _groupIndex = State(initialValue: RecoveryKit.randomConfirmIndex(for: kit))
    }

    private var confirmed: Bool { RecoveryKit.confirms(entry: entry, group: groupIndex, of: kit) }

    var body: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            switch step {
            case .show: show
            case .confirm: confirm
            }
        }
        .confirmationDialog("Skip the Recovery Kit?", isPresented: $confirmingSkip, titleVisibility: .visible) {
            Button("Skip for now", role: .destructive, action: onFinish)
            Button("Go back", role: .cancel) {}
        } message: {
            Text("Without it, a forgotten master password can't be recovered, and Tuck can't reset it for you. You can make a new kit any time in Settings.")
        }
        .onDisappear { entry = "" }
    }

    private var show: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Your Recovery Kit").tuckType(TuckTokens.Typography.headline)
            Text("If you forget your master password, this kit is the only way back in. Tuck can't reset it for you, so keep it somewhere safe and offline.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)

            RecoveryKitCard(kit: kit)

            Button("Print or save as PDF", systemImage: "printer") { KitPrinter.present(kit: kit) }
                .buttonStyle(TuckButtonStyle())
                .help("Opens the print panel; PDF is in its menu")

            AdaptiveButtonRow {
                Button("I'll do this later") { confirmingSkip = true }
                    .buttonStyle(TuckButtonStyle())
                    .fixedSize()
            } trailing: {
                Button("I've saved it") { step = .confirm }
                    .tuckPrimaryButton()
                    .keyboardShortcut(.defaultAction)
            }
            Text("Without a kit, a forgotten master password can't be recovered. You can make a new one in Settings.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Check your copy").tuckType(TuckTokens.Typography.headline)
            Text("Look at what you saved and type group \(groupIndex + 1) of \(RecoveryKit.groups(kit).count). That's the \(ordinal(groupIndex + 1)) set of four characters.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)

            TextField("Group \(groupIndex + 1)", text: $entry)
                .textFieldStyle(.plain)
                .font(.system(.title3, design: .monospaced, weight: .semibold))
                .tuckNoAutocapitalization()
                .autocorrectionDisabled()
                .focused($entryFocused)
                .padding(.horizontal, TuckTokens.Spacing.md)
                .frame(minHeight: TuckMetrics.field)
                .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.button))
                .accessibilityLabel("Group \(groupIndex + 1) of your Recovery Kit")
                .onChange(of: entry) {
                    let cleaned = String(RecoveryKit.normalized(entry).prefix(RecoveryKit.groupSize))
                    if cleaned != entry { entry = cleaned }
                }
                .onSubmit { if confirmed { onFinish() } }

            if entry.count == RecoveryKit.groupSize, !confirmed {
                Text("That doesn't match. Check group \(groupIndex + 1) on your copy.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
            } else if confirmed {
                Label("That matches.", systemImage: "checkmark.circle")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.ok)
            }

            AdaptiveButtonRow {
                Button("Show the kit again") { entry = ""; step = .show }
                    .buttonStyle(TuckButtonStyle())
                    .fixedSize()
            } trailing: {
                Button("Done", action: onFinish)
                    .tuckPrimaryButton()
                    .disabled(!confirmed)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .task { entryFocused = true }
    }

    private func ordinal(_ n: Int) -> String {
        let words = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth"]
        return n >= 1 && n <= words.count ? words[n - 1] : "\(n)th"
    }
}

// MARK: - From Settings

/// Settings → Recovery Kit: set one up, or replace the current one, then the same show-and-confirm flow.
struct RecoveryKitSheet: View {
    let model: AppModel
    let request: RecoveryKitRequest
    let close: () -> Void

    private enum Stage { case confirm, working, kit(String), failed }
    @State private var stage = Stage.confirm

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                switch stage {
                case .confirm: confirm
                case .working:
                    HStack(spacing: TuckTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Making your kit…").tuckType(TuckTokens.Typography.body)
                    }
                case .kit(let kit):
                    KitFlowView(kit: kit, onFinish: close)
                case .failed:
                    Text(model.errorMessage ?? "Something went wrong. Please try again.")
                        .tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckTokens.Colors.danger)
                    Button("Close", action: close).buttonStyle(TuckButtonStyle())
                }
            }
            .padding(TuckTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(TuckTokens.Colors.paper)
        .onAppear { if request == .setUp, case .confirm = stage { start() } }
        .onDisappear { stage = .confirm }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Make a new Recovery Kit?").tuckType(TuckTokens.Typography.headline)
            Text("Your current kit will stop working. Make sure you can replace every copy of it, including any printout.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(TuckButtonStyle()).fixedSize()
            } trailing: {
                Button("Make a new kit") { start() }.tuckPrimaryButton()
            }
        }
    }

    private func start() {
        // TODO: ask for the master password or biometrics before showing a new kit.
        stage = .working
        Task {
            if let kit = await model.rotateRecovery() { stage = .kit(kit) } else { stage = .failed }
        }
    }
}
