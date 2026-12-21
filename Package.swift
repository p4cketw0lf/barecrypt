// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BareCrypt",
    platforms: [
        .macOS("26.0")
    ],
    products: [
        .library(name: "BareCryptCore", targets: ["BareCryptCore"]),
        .executable(name: "BareCryptApp", targets: ["BareCryptApp"])
    ],
    targets: [
        .target(
            name: "BareCryptCore",
            path: "Sources/BareCryptCore",
            linkerSettings: [
                .linkedLibrary("z")
            ]
        ),
        .executableTarget(
            name: "BareCryptApp",
            dependencies: ["BareCryptCore"],
            path: "Sources/BareCryptApp"
        ),
        .testTarget(
            name: "BareCryptCoreTests",
            dependencies: ["BareCryptCore"],
            path: "Tests/BareCryptCoreTests"
        )
    ]
)
