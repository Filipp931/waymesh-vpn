# Waymesh native tunnel core

Android's VpnService passes a raw TUN descriptor. An Apple packet tunnel
provider exchanges packets over a connected Unix datagram socket pair.
One IPv4 packet per read or write, no family prefix, MTU 1280. Rust duplicates
the supplied descriptor and sets nonblocking mode on the shared file
description. The caller owns the original and may close it after start.

Use [the C header](include/waymesh_mobile.h) or the static JNI methods on
`com.waymesh.vpn.NativeBridge` in `libwaymesh_mobile`. Start accepts an fd
and up to 4096 bytes of UTF-8 JSON with exactly four fields.

| Field | Value |
| --- | --- |
| format | `waymesh-client/v1` |
| server | IPv4 address string |
| port | Integer from 1024 through 65535 |
| key | 32 random bytes in standard padded Base64 |

A zero start result means a worker was launched. Status 1 means starting.
Status 2 requires successful encrypted TCP and UDP challenges to the
configured relay at startup. It does not measure continuous availability.
Status −5 indicates probe failure and −6 indicates a tunnel error. The Android
and Apple clients release VPN routes on terminal failure. Neither client
provides an OS kill switch. Stop synchronously joins the
worker. Call it before restarting, including after failure.

The host app configures DNS and routes, keeps the relay reachable outside
the VPN and captures both IPv4 and IPv6. The core drops IPv6, fragments,
oversize datagrams and unsupported protocols. smoltcp terminates device
TCP. Only the configured Shadowsocks 2022 relay receives outbound
connections. TCP and ordinary UDP each allow 64 flows with 16 input
packets per flow. TCP windows are 32 KiB. All paths share 128 output
packets. Congestion drops packets. Idle flows expire after 60 seconds
for UDP or five minutes for TCP.

Single-question DNS queries on UDP port 53 share one relay session per
resolver, independently of client ports. Up to four resolvers each have
256 input slots and 256 outstanding queries with a ten-second timeout.
Each query gets a random ID that is never reused within that session.
After 32,768 queries the session drains pending replies before reopening.
Replies must match the resolver, session, ID and exact question before
the original ID and client address are restored. Other UDP payloads
use ordinary per-flow forwarding. DNS over TCP uses the TCP flow limit.

If an authenticated reply from the configured relay matches the client
session and destination but the relay session ID has changed, the core
drops that reply and opens a new UDP association with a fresh client ID
and replay window. Queued requests continue. In-flight datagrams and
pending DNS replies are lost, so clients may need to retry.

## Checks

From the repository root, run the same Linux check as CI.

```sh
docker build --platform linux/amd64 --progress plain --output type=cacheonly -f mobile/core/check.Dockerfile .
```

The build uses Rust 1.96.0, fetches locked dependencies and runs the
following checks as an unprivileged user with networking disabled.

```sh
cargo fmt --check
rustfmt --edition 2024 --check ../../crates/link/src/lib.rs
cargo clippy --workspace --frozen --all-targets --all-features -- -D warnings
cargo test --workspace --frozen --all-features
```

Tests use synthetic keys, a Unix datagram pair and encrypted loopback
listeners. They check the C entry point, wrong keys, dropped UDP replays
and raw TCP and UDP replies. Tests also cover 256 concurrent queries
with identical IDs, reordered replies and DNS when all 64 ordinary UDP
flows are occupied. Native routing, signing, background operation
and device resource limits require separate platform checks.
