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
            url: "https://github.com/startips/xmusic-sdk/releases/download/core-v0.3.0/XmusicSdkFFI.xcframework.zip",
            checksum: "b1ebe64c6396cbbb4cc7818b7c5a3fd98f24d445d28750b385320bdea2a0404a"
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
