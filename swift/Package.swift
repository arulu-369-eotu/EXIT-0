// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "ExitZero",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "ExitZero", targets: ["ExitZero"])],
    targets: [
        .target(name: "ExitZero"),
        .testTarget(name: "ExitZeroTests", dependencies: ["ExitZero"])
    ]
)
