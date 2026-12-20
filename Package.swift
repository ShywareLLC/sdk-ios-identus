// swift-tools-version: 5.9
// Shyware Identus holder: an in-app Identus edge agent for a tenant's membership
// credential. Separate from sdk-ios so apps that never use Identus never resolve
// the Identus SDK's dependency tree.
import PackageDescription

let package = Package(
    name: "ShywareIdentusHolder",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "ShywareIdentusHolder", targets: ["ShywareIdentusHolder"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hyperledger-identus/sdk-swift", exact: "8.1.1"),
        // Held at swift-bases 0.2 / swift-multibase < 0.2.2: later releases add a throwing
        // Data(base64URLEncoded:) that breaks didcore-swift (used by the Identus SDK) under Swift 6.4.
        .package(url: "https://github.com/swift-libp2p/swift-multibase.git", "0.2.0"..<"0.2.2"),
        .package(url: "https://github.com/swift-libp2p/swift-bases.git", .upToNextMinor(from: "0.2.0")),
    ],
    targets: [
        .target(
            name: "ShywareIdentusHolder",
            dependencies: [
                .product(name: "EdgeAgent", package: "sdk-swift"),
                .product(name: "Builders", package: "sdk-swift"),
                .product(name: "Domain", package: "sdk-swift"),
                .product(name: "Castor", package: "sdk-swift"),
                .product(name: "Pluto", package: "sdk-swift"),
                // Linked only so the version holds above reach apps that use this package.
                .product(name: "Multibase", package: "swift-multibase"),
                .product(name: "Base64", package: "swift-bases"),
            ]
        ),
        .testTarget(name: "ShywareIdentusHolderTests", dependencies: ["ShywareIdentusHolder"]),
    ]
)
