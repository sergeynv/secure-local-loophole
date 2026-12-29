// swift-tools-version: 6.2
// Secure Localhost Loophole (SLL). See README.md, docs/DESIGN.md and docs/PLAN.md.
//
// The product's libraries and executables (docs/DESIGN.md 2), which arrive with docs/PLAN.md step by step, and the
// device spikes (spikes/README.md): throwaway tools that checked the platform first. The product never depends on the
// spikes.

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
        .executable(name: "loophole", targets: ["loophole"]),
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
        // The core types, the config files and the state on disk (docs/PLAN.md step 1). No certificates, no sockets.
        .target(
            name: "SLLCore",
            dependencies: [.product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "SLLCoreTests",
            dependencies: ["SLLCore", .product(name: "Crypto", package: "swift-crypto")]
        ),

        // Certificates and the CA set (docs/PLAN.md step 2): templates, the CAs and their planning, server certificates,
        // the device signer and identities, PKCS#12, profiles, certificate details. No sockets.
        .target(
            name: "SLLCerts",
            dependencies: ["SLLCore"] + certificates
        ),
        .testTarget(
            name: "SLLCertsTests",
            dependencies: ["SLLCerts", "SLLCore"] + certificates + nio + [.product(name: "NIOEmbedded", package: "swift-nio")]
        ),

        // The network (docs/PLAN.md step 3): interfaces, ipconfig, classification, the watcher, the listener plan, set
        // and factory, the socket scan.
        .target(
            name: "SLLNet",
            dependencies: ["SLLCore"] + nio
        ),
        .testTarget(
            name: "SLLNetTests",
            dependencies: ["SLLNet", "SLLCore"] + nio + [.product(name: "NIOEmbedded", package: "swift-nio")],
            resources: [.copy("fixtures")]
        ),

        // The engine (docs/PLAN.md step 4): TLS with the device signer as the client trust root, the device list on
        // every request, the request checks, the proxy to 127.0.0.1, the WebSocket relay, the limits.
        .target(
            name: "SLLProxy",
            dependencies: nio + certificates
        ),
        .testTarget(
            name: "SLLProxyTests",
            dependencies: ["SLLProxy", "SLLCerts", "SLLCore"] + nio + certificates
                + [.product(name: "NIOEmbedded", package: "swift-nio")]
        ),

        // The device's pages on the setup listener (docs/PLAN.md step 7): the setup and enroll pages, the CA profiles
        // over plain http, the identity over https, one enrollment at a time. Home on 8443 joins in step 9.
        .target(
            name: "SLLWeb",
            dependencies: ["SLLCore", "SLLCerts", "SLLProxy"] + nio + certificates
        ),
        .testTarget(
            name: "SLLWebTests",
            dependencies: ["SLLWeb", "SLLProxy", "SLLCerts", "SLLCore"] + nio + certificates
                + [.product(name: "NIOEmbedded", package: "swift-nio")]
        ),

        // The setup window's side and its protocol (docs/PLAN.md step 7): JSON lines between the daemon and
        // `loophole setup-window`, the daemon's client for the child process, the window's session, the Touch ID gate,
        // the QR code.
        .target(
            name: "SLLSetup",
            dependencies: ["SLLCore"]
        ),
        // The setup window, AppKit: Touch ID, then the QR window. Holds no keys. Run as `loophole setup-window`, the app
        // bundle's own executable, which the daemon spawns for one enrollment (docs/DESIGN.md 2).
        .target(
            name: "SLLSetupWindow",
            dependencies: ["SLLSetup", "SLLCore"]
        ),
        .testTarget(
            name: "SLLSetupTests",
            dependencies: ["SLLSetup", "SLLCore"]
        ),

        // The admin page and its API on 127.0.0.1:9171 (docs/PLAN.md step 8): the seam the daemon answers through, the
        // server, the router, the guards, the peer lookup, the JSON of web/api/v1.
        .target(
            name: "SLLAdmin",
            dependencies: ["SLLCore", "SLLCerts", "SLLNet"] + nio + [.product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "SLLAdminTests",
            dependencies: ["SLLAdmin", "SLLSchemaCheck", "SLLCerts", "SLLNet", "SLLCore"] + nio + certificates
                + [.product(name: "NIOEmbedded", package: "swift-nio")]
        ),
        // The JSON Schema profile of web/api/v1 and the web side's contract files, for the test targets only.
        .target(
            name: "SLLSchemaCheck",
            path: "Tests/SLLSchemaCheck"
        ),

        // The daemon (docs/PLAN.md steps 5 to 7): the Gateway actor, the keys, the log, the CLI.
        .target(
            name: "SLLDaemon",
            dependencies: ["SLLCore", "SLLCerts", "SLLNet", "SLLProxy", "SLLWeb", "SLLSetup", "SLLAdmin"] + nio
                + certificates
        ),
        // Secure Localhost Loophole.app's executable: the daemon, the CLI, and the setup window.
        .executableTarget(
            name: "loophole",
            dependencies: ["SLLDaemon", "SLLSetupWindow", "SLLSetup"]
        ),
        .testTarget(
            name: "SLLDaemonTests",
            dependencies: ["SLLDaemon", "SLLAdmin", "SLLSchemaCheck", "SLLSetup", "SLLWeb", "SLLProxy", "SLLNet", "SLLCerts", "SLLCore"]
                + nio + certificates + [.product(name: "NIOEmbedded", package: "swift-nio")]
        ),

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
