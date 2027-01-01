# Waymesh for iPhone and Mac

The native SwiftUI clients target iOS 17+ and macOS 14+ on Apple silicon.
Each app embeds its own packet tunnel extension linked to the
[shared Rust library](../core/). English and Russian, light and dark appearance
and automatic system defaults are available in the main window.

## Profile and connection

1. Obtain a private `.waymesh` file for a compatible Waymesh relay. The
   UTF-8 JSON object has four fields, at most 4096 bytes in total.
   `format` is `waymesh-client/v1`, `server` is a unicast IPv4 literal,
   `port` is an integer from 1024 through 65535, and `key` is 32 random
   bytes in padded standard Base64. Use a secure channel for transfer.
2. Select **Import profile** and check the displayed address. The app keeps
   one profile in its [shared Keychain group](https://developer.apple.com/documentation/xcode/configuring-keychain-sharing)
   on this device, accessible after first unlock. The original file remains
   wherever you saved it. Protect or delete that file separately.
3. Optionally select **Connect on demand** before connecting. Confirm
   **Connect** and approve the system VPN configuration. The provider reports
   readiness after the Rust core completes its initial TCP and UDP probes.
   The status follows the OS connection, without continuous reachability checks.
4. **Disconnect** also turns off On Demand. While disconnected, **Remove**
   removes the VPN entry and the local Keychain copy. Server-side revocation
   is separate.

[App](App/) manages the VPN entry and consent. [Shared](Shared/) defines
validation, storage and network policy. The [provider](Tunnel/PacketTunnelProvider.swift)
uses [packetFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider/packetflow)
and an in-process Unix datagram socket pair. Each message contains one raw
IPv4 packet with a 1280-byte MTU. Rust duplicates the descriptor at startup.

The provider requests enforced default IPv4 and IPv6 routes with one IPv4
exception covering **all traffic to the relay IP**. It sets Cloudflare DNS
to 1.1.1.1 through the tunnel, or 1.0.0.1 if the relay uses 1.1.1.1.
Captured IPv6 is dropped. There is no LAN bypass, so local services may
be unavailable. On Demand does not guarantee uninterrupted protection.
Review [Apple's routing rules](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)
before using this on a device.

## Build and verification

[Apple CI](../../.github/workflows/apple.yml) generates the project with
XcodeGen on macOS, runs [hostless XCTest](Tests/) on Mac and iPhone Simulator,
builds the locked Rust static library for each device platform and checks
the embedded extension in each unsigned Release build. It rejects a runtime
dependency on `libwaymesh_mobile.dylib` with `otool -L`. It uses no signing
credentials and publishes no installable app. Tests cover synthetic profiles,
routes, DNS and packet filtering. They never install a VPN configuration.

For development on an Apple silicon Mac with Xcode and rustup installed,
run these commands from `mobile/apple`.

```sh
brew install xcodegen
rustup toolchain install 1.96.0 --profile minimal --target aarch64-apple-ios,aarch64-apple-darwin
IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo +1.96.0 build --manifest-path ../core/Cargo.toml --release --locked --target aarch64-apple-ios
MACOSX_DEPLOYMENT_TARGET=14.0 cargo +1.96.0 build --manifest-path ../core/Cargo.toml --release --locked --target aarch64-apple-darwin
xcodegen generate
open Waymesh.xcodeproj
```

For a signed development build, use an Apple Developer Program team and
unique bundle IDs. Change `WAYMESH_ID` in the generated project and select the
same team on the app and its tunnel target. Provision both IDs with
[Network Extensions](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider)
for packet tunnels and the matching Keychain Sharing group. Use an Apple
Development certificate, matching profiles and a registered test device.
Enable Developer Mode on iPhone. Run the **WaymeshIOS** or **WaymeshMac**
scheme from Xcode. Regeneration resets local project changes.

Apple restricts macOS packet tunnel **app extension** distribution to the Mac
App Store. Direct Developer ID distribution requires a separate system
extension. See [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).
No store submission or Developer ID installer is provided here.

Signed device tests are still required for Keychain sharing, consent,
relay reachability, DNS and IPv6 behavior, network changes, sleep, On Demand
and restoration of pre-VPN routes after failure or disconnect. A successful
unsigned build cannot establish leak protection.
