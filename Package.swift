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
            url: "https://github.com/startips/xmusic-sdk/releases/download/core-v0.2.0/XmusicSdkFFI.xcframework.zip",
            checksum: "ebc399df02b8e2bc7d7844d09de178eb11a1b726826e0aa057cb07dbf8524dc8"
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
