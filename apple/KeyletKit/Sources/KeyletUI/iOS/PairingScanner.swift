#if os(iOS)
import AVFoundation
import SwiftUI
import UIKit
import KeyletKit

/// Reads QR codes from the back camera. Nothing is recorded or saved. The capture session is only
/// touched on `queue`, which is what makes `@unchecked Sendable` true.
nonisolated final class PairingCamera: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "app.keylet.pairing-camera")
    private let onText: @MainActor @Sendable (String) -> Void
    private var configured = false

    init(onText: @escaping @MainActor @Sendable (String) -> Void) { self.onText = onText }

    static var device: AVCaptureDevice? { .default(.builtInWideAngleCamera, for: .video, position: .back) }
    /// False in the Simulator. Looked up once: a device doesn't gain or lose its back camera.
    static let exists = device != nil

    func start() {
        queue.async { [self] in
            if !configured { configure() }
            if configured, !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        queue.async { [self] in if session.isRunning { session.stopRunning() } }
    }

    private func configure() {
        guard let device = Self.device, let input = try? AVCaptureDeviceInput(device: device) else { return }
        let output = AVCaptureMetadataOutput()
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard session.canAddInput(input), session.canAddOutput(output) else { return }
        session.addInput(input)
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return }
        output.metadataObjectTypes = [.qr]
        output.setMetadataObjectsDelegate(self, queue: queue)
        configured = true
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection
    ) {
        guard let text = objects.lazy.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first
        else { return }
        Task { @MainActor [onText] in onText(text) }
    }
}

/// The live picture, kept upright when the device turns.
private struct CameraPreview: UIViewRepresentable {
    let camera: PairingCamera

    func makeUIView(context: Context) -> PreviewView { PreviewView(camera: camera) }
    func updateUIView(_ view: PreviewView, context: Context) {}

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        private var preview: AVCaptureVideoPreviewLayer? { layer as? AVCaptureVideoPreviewLayer }
        private var rotation: AVCaptureDevice.RotationCoordinator?
        private var observation: NSKeyValueObservation?

        init(camera: PairingCamera) {
            super.init(frame: .zero)
            preview?.session = camera.session
            preview?.videoGravity = .resizeAspectFill
            if let device = PairingCamera.device {
                let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: preview)
                rotation = coordinator
                observation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview) { [weak self] _, _ in
                    Task { @MainActor in self?.applyRotation() }
                }
            }
        }

        @available(*, unavailable) required init?(coder: NSCoder) { fatalError("not used") }

        override func layoutSubviews() {
            super.layoutSubviews()
            applyRotation()
        }

        private func applyRotation() {
            guard let angle = rotation?.videoRotationAngleForHorizonLevelPreview,
                  let connection = preview?.connection, connection.isVideoRotationAngleSupported(angle) else { return }
            connection.videoRotationAngle = angle
        }
    }
}

/// Whether this device can scan right now.
enum CameraAccess: Equatable {
    case asking, ready, denied
    /// No back camera (the Simulator): words only.
    case none

    static var current: CameraAccess {
        guard PairingCamera.exists else { return .none }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .ready
        case .notDetermined: return .asking
        default: return .denied
        }
    }
}

/// A square viewfinder that hands over the first Keylet pairing code it sees.
struct PairingScanner: View {
    let found: (String) -> Void

    @State private var camera: PairingCamera?
    @State private var access = CameraAccess.current
    @State private var wrongCode = false
    @State private var done = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            ZStack {
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet).fill(KeyletFill())
                switch access {
                case .ready:
                    if let camera { CameraPreview(camera: camera) }
                    ViewfinderCorners()
                        .stroke(.white, style: StrokeStyle(lineWidth: 5, lineCap: .round, lineJoin: .round))
                        .shadow(color: .black.opacity(0.35), radius: 3)
                        .padding(44)
                case .denied: denied
                case .asking, .none: EmptyView()
                }
            }
            .aspectRatio(1, contentMode: .fit)
            .frame(maxWidth: 340)
            .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet))
            .frame(maxWidth: .infinity)
            .accessibilityElement(children: access == .denied ? .contain : .ignore)
            .accessibilityLabel("Camera, looking for the QR code on your other device")
            .accessibilityIdentifier("joinDevice.scanner")
            if wrongCode {
                Text(JoinDeviceCopy.wrongQR)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("joinDevice.wrongQR")
            }
        }
        .task {
            if access == .asking { access = await AVCaptureDevice.requestAccess(for: .video) ? .ready : .denied }
            // Closed while the permission question was up: nothing would stop the camera again.
            guard !Task.isCancelled else { return }
            startIfReady()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { camera?.stop() }
            // Back from Settings, where the camera may have been allowed.
            if phase == .active, access != .asking { access = .current; startIfReady() }
        }
        .onDisappear { camera?.stop(); camera = nil }
        .sensoryFeedback(.success, trigger: done)
    }

    private var denied: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.cameraDenied)
                .keyletType(KeyletTokens.Typography.body)
                .multilineTextAlignment(.center)
            Button("Open Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
            }
            .buttonStyle(KeyletButtonStyle())
        }
        .padding(KeyletTokens.Spacing.xl)
    }

    private func startIfReady() {
        guard access == .ready, !done else { return }
        if camera == nil { camera = PairingCamera(onText: read) }
        camera?.start()
    }

    private func read(_ text: String) {
        guard !done else { return }
        guard text.hasPrefix(JoinDeviceModel.qrPrefix) else { wrongCode = true; return }
        done = true
        camera?.stop()
        found(text)
    }
}

/// Four rounded corners that frame the code.
private nonisolated struct ViewfinderCorners: Shape {
    func path(in r: CGRect) -> Path {
        let arm = min(r.width, r.height) * 0.16, radius: CGFloat = 18
        var p = Path()
        let corners = [(r.minX, r.minY, 1.0, 1.0), (r.maxX, r.minY, -1.0, 1.0),
                       (r.maxX, r.maxY, -1.0, -1.0), (r.minX, r.maxY, 1.0, -1.0)]
        for (x, y, dx, dy) in corners {
            p.move(to: CGPoint(x: x, y: y + dy * (radius + arm)))
            p.addLine(to: CGPoint(x: x, y: y + dy * radius))
            p.addQuadCurve(to: CGPoint(x: x + dx * radius, y: y), control: CGPoint(x: x, y: y))
            p.addLine(to: CGPoint(x: x + dx * (radius + arm), y: y))
        }
        return p
    }
}
#endif
