// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "HyprCircuit",
    platforms: [.macOS(.v12)],
    targets: [
        .executableTarget(
            name: "HyprCircuit",
            path: "Sources/HyprCircuit"
        )
    ]
)
