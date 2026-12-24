// swift-tools-version: 6.2
// Secure Localhost Loophole (SLL). See README.md, docs/DESIGN.md and docs/PLAN.md.
//
// For now the package holds only the device spikes (spikes/README.md): throwaway tools that check the platform
// behaviour the design depends on, before any product code is written. The product's targets arrive with
// docs/PLAN.md, step by step.

import PackageDescription

let nio: [Target.Dependency] = [
    .product(name: "NIOCore", package: "swift-nio"),
    .product(name: "NIOPosix", package: "swift-nio"),
    .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
    .product(name: "NIOTLS", package: "swift-nio"),
    .product(name: "NIOHTTP1", package: "swift-nio"),
    .product(name: "NIOWebSocket", package: "swift-nio"),
    .product(name: "NIOSSL", package: "swift-nio-ssl"),
]

let certificates: [Target.Dependency] = [
    .product(name: "X509", package: "swift-certificates"),
    .product(name: "Crypto", package: "swift-crypto"),
    .product(name: "SwiftASN1", package: "swift-asn1"),
]

let package = Package(
    name: "secure-local-loophole",
    platforms: [.macOS(.v26)],
    products: [
        .executable(name: "sll-spike", targets: ["sll-spike"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.106.1"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.39.1"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0" ..< "5.0.0"),
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.0.0"),
    ],
    targets: [
        // What the spikes share: throwaway certificates and profiles, the Mac's interfaces, the TLS listeners.
        .target(
            name: "SpikeKit",
            dependencies: certificates + nio,
            path: "spikes/SpikeKit"
        ),
        .executableTarget(
            name: "sll-spike",
            dependencies: ["SpikeKit"] + certificates + nio,
            path: "spikes/sll-spike"
        ),
        // In-memory checks of the spikes' certificates, profiles and TLS settings: no sockets, so they run anywhere.
        .testTarget(
            name: "SpikeKitTests",
            dependencies: ["SpikeKit"] + certificates + nio + [.product(name: "NIOEmbedded", package: "swift-nio")],
            path: "spikes/Tests/SpikeKitTests"
        ),
    ]
)
