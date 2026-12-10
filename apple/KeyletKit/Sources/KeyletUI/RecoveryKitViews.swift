import CoreImage.CIFilterBuiltins
import SwiftUI
import KeyletKit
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
                .background(Color.white, in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip))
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
        VStack(spacing: KeyletTokens.Spacing.lg) {
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 84), spacing: KeyletTokens.Spacing.sm)],
                spacing: KeyletTokens.Spacing.md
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
        .padding(KeyletTokens.Spacing.lg)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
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
                Text("Keylet Recovery Kit").font(.system(size: 30, weight: .bold, design: .rounded))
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
                Text("3.  Making a new kit in Keylet replaces this one, and this one stops working.")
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
        operation.jobTitle = "Keylet Recovery Kit"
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
        info.jobName = "Keylet Recovery Kit"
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
    /// Called once the kit is confirmed (the person typed a group back). Replacing flows store the kit here.
    let onFinish: () -> Void
    /// True when this kit will replace a working one: the copy says the current kit keeps working until the end.
    var replacing = false
    /// Called for "I'll do this later" / "Cancel". Defaults to `onFinish`, which is right for a kit that is already stored.
    var onSkip: (() -> Void)?

    private enum Step { case show, confirm }

    @State private var step = Step.show
    @State private var groupIndex: Int
    @State private var entry = ""
    @State private var confirmingSkip = false
    @FocusState private var entryFocused: Bool

    init(kit: String, replacing: Bool = false, onSkip: (() -> Void)? = nil, onFinish: @escaping () -> Void) {
        self.kit = kit
        self.onFinish = onFinish
        self.replacing = replacing
        self.onSkip = onSkip
        _groupIndex = State(initialValue: RecoveryKit.randomConfirmIndex(for: kit))
    }

    private var confirmed: Bool { RecoveryKit.confirms(entry: entry, group: groupIndex, of: kit) }

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            switch step {
            case .show: show
            case .confirm: confirm
            }
        }
        .confirmationDialog("Skip the Recovery Kit?", isPresented: $confirmingSkip, titleVisibility: .visible) {
            Button("Skip for now", role: .destructive) { (onSkip ?? onFinish)() }
            Button("Go back", role: .cancel) {}
        } message: {
            Text("Without it, a forgotten master password can't be recovered, and Keylet can't reset it for you. You can make a new kit any time in Settings.")
        }
        .onDisappear { entry = "" }
    }

    private var show: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(replacing ? "Your new Recovery Kit" : "Your Recovery Kit").keyletType(KeyletTokens.Typography.headline)
            Text(replacing
                 ? "Save this kit somewhere safe and offline. Your current kit keeps working until you confirm this one on the next step."
                 : "If you forget your master password, this kit is the only way back in. Keylet can't reset it for you, so keep it somewhere safe and offline.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)

            RecoveryKitCard(kit: kit)

            Button("Print or save as PDF", systemImage: "printer") { KitPrinter.present(kit: kit) }
                .buttonStyle(KeyletButtonStyle())
                .help("Opens the print panel; PDF is in its menu")

            AdaptiveButtonRow {
                Button(replacing ? "Cancel" : "I'll do this later") {
                    if replacing { (onSkip ?? onFinish)() } else { confirmingSkip = true }
                }
                .buttonStyle(KeyletButtonStyle())
                .fixedSize()
            } trailing: {
                Button("I've saved it") { step = .confirm }
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
            }
            if !replacing {
                Text("Without a kit, a forgotten master password can't be recovered. You can make a new one in Settings.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Check your copy").keyletType(KeyletTokens.Typography.headline)
            Text("Look at what you saved and type group \(groupIndex + 1) of \(RecoveryKit.groups(kit).count). That's the \(ordinal(groupIndex + 1)) set of four characters.\(replacing ? " When it matches, your new kit replaces the old one." : "")")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)

            TextField("Group \(groupIndex + 1)", text: $entry)
                .textFieldStyle(.plain)
                .font(.system(.title3, design: .monospaced, weight: .semibold))
                .keyletNoAutocapitalization()
                .autocorrectionDisabled()
                .focused($entryFocused)
                .keyletField(focused: entryFocused)
                .accessibilityLabel("Group \(groupIndex + 1) of your Recovery Kit")
                .onChange(of: entry) {
                    let cleaned = String(RecoveryKit.normalized(entry).prefix(RecoveryKit.groupSize))
                    if cleaned != entry { entry = cleaned }
                }
                .onSubmit { if confirmed { onFinish() } }

            if entry.count == RecoveryKit.groupSize, !confirmed {
                Text("That doesn't match. Check group \(groupIndex + 1) on your copy.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
            } else if confirmed {
                Label("That matches.", systemImage: "checkmark.circle")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.ok)
            }

            AdaptiveButtonRow {
                Button("Show the kit again") { entry = ""; step = .show }
                    .buttonStyle(KeyletButtonStyle())
                    .fixedSize()
            } trailing: {
                Button("Done", action: onFinish)
                    .keyletPrimaryButton()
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

/// Settings → Recovery Kit: set one up, or replace the current one. Asks for the master password if it
/// wasn't typed recently, then shows the new kit and stores it only after the person confirms it.
/// The steps live in `RecoveryKitRotation`; every way out of this sheet drops an unconfirmed kit.
struct RecoveryKitSheet: View {
    let model: AppModel
    let request: RecoveryKitRequest
    let close: () -> Void

    @State private var flow: RecoveryKitRotation
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    init(model: AppModel, request: RecoveryKitRequest, close: @escaping () -> Void) {
        self.model = model
        self.request = request
        self.close = close
        _flow = State(initialValue: RecoveryKitRotation(model: model, replacing: request == .replace, chain: request == .chain))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                switch flow.stage {
                case .password: passwordStep
                case .warning: warning
                case .working, .committing:
                    HStack(spacing: KeyletTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text(flow.stage == .committing ? "Saving your kit…" : "Making your kit…")
                            .keyletType(KeyletTokens.Typography.body)
                    }
                case .kit(let kit):
                    if let error = flow.commitError {
                        Text(error).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.danger)
                    }
                    KitFlowView(kit: kit, replacing: flow.replacing, onSkip: dismiss) {
                        Task { await flow.confirmSaved() }
                    }
                case .done:
                    Label(flow.successMessage, systemImage: "checkmark.circle")
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletTokens.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Done", action: close).keyletPrimaryButton()
                case .failed(let message):
                    Text(message)
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletTokens.Colors.danger)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Close", action: dismiss).buttonStyle(KeyletButtonStyle())
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); await flow.start() }
        .onChange(of: model.sessionID) { dismiss() }
        .onDisappear {
            password = ""
            flow.cancelInBackground()
        }
    }

    /// Cancels any unconfirmed kit, then closes. The current kit keeps working.
    private func dismiss() {
        Task {
            await flow.cancel()
            close()
        }
    }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(flow.replacing || flow.chain ? "Make a new Recovery Kit" : "Set up a Recovery Kit").keyletType(KeyletTokens.Typography.headline)
            Text("Enter your master password to continue.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($passwordFocused)
                .keyletField(focused: passwordFocused)
                .disabled(model.isWorking)
                .accessibilityLabel("Master password")
                .onSubmit(submitPassword)
            LockoutAware(model: model) { state in
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                    LockoutNotice(state: state, error: model.errorMessage)
                    passwordButtons(state)
                }
            }
        }
        .task { passwordFocused = true }
    }

    private func passwordButtons(_ state: LockoutState) -> some View {
        Group {
            AdaptiveButtonRow {
                Button("Cancel", action: dismiss).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button(action: submitPassword) {
                    if model.isWorking {
                        HStack(spacing: KeyletTokens.Spacing.sm) {
                            ProgressView().controlSize(.small)
                            Text("Checking…")
                        }
                    } else {
                        if case .waiting(let seconds) = state { Text("Try again in \(seconds) s") } else { Text("Continue") }
                    }
                }
                .keyletPrimaryButton()
                .disabled(password.isEmpty || model.isWorking || state.isWaiting)
            }
        }
    }

    private var warning: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Make a new Recovery Kit?").keyletType(KeyletTokens.Typography.headline)
            Text("Your current kit will stop working once you confirm the new one. Until then it keeps working. Make sure you can replace every copy of it, including any printout.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("Cancel", action: dismiss).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Make a new kit") { Task { await flow.confirmWarning() } }.keyletPrimaryButton()
            }
        }
    }

    private func submitPassword() {
        guard !password.isEmpty, !model.isWorking, model.remainingLockout() == 0 else { return }
        let pw = password
        Task {
            await flow.submitPassword(pw)
            if flow.stage == .password { passwordFocused = true } else { password = "" }
        }
    }
}
