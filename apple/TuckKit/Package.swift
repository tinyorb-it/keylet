// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "TuckKit",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [
        .library(name: "TuckKit", targets: ["TuckKit"]),
    ],
    targets: [
        .target(name: "TuckKit"),
        .testTarget(name: "TuckKitTests", dependencies: ["TuckKit"]),
    ],
    swiftLanguageModes: [.v6]
)
