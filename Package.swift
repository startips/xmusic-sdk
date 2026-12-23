// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "XmusicSdk",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .library(
            name: "XmusicSdk",
            targets: ["XmusicSdk"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "XmusicSdkFFI",
            url: "https://github.com/startips/xmusic-sdk/releases/download/core-v0.1.0/XmusicSdkFFI.xcframework.zip",
            checksum: "0000000000000000000000000000000000000000000000000000000000000000"
        ),
        .target(
            name: "XmusicSdk",
            dependencies: ["XmusicSdkFFI"],
            path: "bindings/apple/Sources/XmusicSdk",
            linkerSettings: [
                .linkedFramework("Security"),
            ]
        ),
    ]
)
