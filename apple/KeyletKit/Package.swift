// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "KeyletKit",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [
        .library(name: "KeyletKit", targets: ["KeyletKit"]),
        .library(name: "KeyletUI", targets: ["KeyletUI"]),
    ],
    targets: [
        // Static Rust core + C header, produced by apple/scripts/build-core.sh (gitignored).
        .binaryTarget(
            name: "KeyletCoreFFI",
            path: "Frameworks/KeyletCoreFFI.xcframework"
        ),
        // Only the UniFFI-generated Swift bindings (also produced by build-core.sh).
        .target(
            name: "KeyletCore",
            dependencies: ["KeyletCoreFFI"]
        ),
        .target(
            name: "KeyletKit",
            dependencies: ["KeyletCore"]
        ),
        // Shared SwiftUI views and view models (macOS app now, iOS app next).
        .target(
            name: "KeyletUI",
            dependencies: ["KeyletKit"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .testTarget(name: "KeyletKitTests", dependencies: ["KeyletKit"]),
        .testTarget(name: "KeyletUITests", dependencies: ["KeyletUI"]),
    ],
    swiftLanguageModes: [.v6]
)
