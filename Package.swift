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
        // Held below 6.0.6: from 6.0.6 ES256KSigner emits standard big-endian R||S, but the Identus
        // SDK still sets invertedBytesR_S around every ES256K signature (written for the old output),
        // so its JWTs come out byte-reversed and the Cloud Agent refuses them ("not signed by EC Public Key").
        .package(url: "https://github.com/beatt83/jose-swift.git", "6.0.0"..<"6.0.6"),
        // jose-swift 6.0.5 is written against secp256k1.swift's pre-0.25 signature API.
        .package(url: "https://github.com/GigaBitcoin/secp256k1.swift.git", "0.23.0"..<"0.25.0"),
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
                .product(name: "jose-swift", package: "jose-swift"),
                .product(name: "P256K", package: "secp256k1.swift"),
            ]
        ),
        .testTarget(name: "ShywareIdentusHolderTests", dependencies: [
            "ShywareIdentusHolder",
            .product(name: "jose-swift", package: "jose-swift"),
            .product(name: "P256K", package: "secp256k1.swift"),
        ]),
    ]
)
