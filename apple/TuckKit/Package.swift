// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "TuckKit",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [
        .library(name: "TuckKit", targets: ["TuckKit"]),
        .library(name: "TuckUI", targets: ["TuckUI"]),
    ],
    targets: [
        // Static Rust core + C header, produced by apple/scripts/build-core.sh (gitignored).
        .binaryTarget(
            name: "TuckCoreFFI",
            path: "Frameworks/TuckCoreFFI.xcframework"
        ),
        // Only the UniFFI-generated Swift bindings (also produced by build-core.sh).
        .target(
            name: "TuckCore",
            dependencies: ["TuckCoreFFI"]
        ),
        .target(
            name: "TuckKit",
            dependencies: ["TuckCore"]
        ),
        // Shared SwiftUI views and view models (macOS app now, iOS app next).
        .target(
            name: "TuckUI",
            dependencies: ["TuckKit"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .testTarget(name: "TuckKitTests", dependencies: ["TuckKit"]),
        .testTarget(name: "TuckUITests", dependencies: ["TuckUI"]),
    ],
    swiftLanguageModes: [.v6]
)
