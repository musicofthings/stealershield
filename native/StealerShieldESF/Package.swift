// swift-tools-version:5.9
import PackageDescription

// StealerShield EndpointSecurity sensor.
//
// This builds a root EndpointSecurity client that streams process-execution and
// credential-file-open events to the StealerShield .NET agent as newline-delimited JSON
// over a Unix domain socket.
//
// IMPORTANT: an EndpointSecurity client requires the restricted entitlement
//   com.apple.developer.endpoint-security.client
// which Apple must grant to your Developer account, and the binary must be signed with a
// provisioning profile that carries it, then notarized. See README.md for the full flow.
// SwiftPM produces the executable; signing/notarization are post-build steps (build-esf.sh).
let package = Package(
    name: "StealerShieldESF",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "StealerShieldESF",
            linkerSettings: [
                .linkedLibrary("EndpointSecurity")
            ]
        )
    ]
)
