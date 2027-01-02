# Windows tunnel

`waymesh_tunnel::run_channels(endpoints, mode, shutdown, ready, status)` owns one
Wintun adapter and the temporary routing and filtering state for one to six
distinct IPv4 and port pairs. Each `waymesh_engine::ChannelEndpoint` selects
Shadowsocks 2022 or a [managed Sail protocol](../engine/README.md).
All can coexist in one pool, subject to the six-channel limit.
`run_pool` and `run` retain the original Shadowsocks APIs. Pools with only
Shadowsocks retain the Rust `shadowsocks-service` 1.25.0 TUN engine and
the [method selected for the endpoint](../link/README.md). Pools with any
managed Sail channel use the embedded Sail library for all
packet traffic. Neither branch starts a third-party VPN executable.
Other operating systems return `Error::Unsupported`.

## Worker and driver

- Use an elevated, dedicated x86-64 Windows worker on Windows 10 version 2004
  or newer, with IP Helper and Base Filtering Engine available. Set its
  executable directory and working directory to the native Program Files
  known folder's `Waymesh` child. Never change cwd while it runs.
- The host owns UAC, installation, restrictive ACLs on the installation tree
  and a trusted worker launch. Ordinary users must have no write or rename
  rights there. Keep the executable, DLL and ancestors free of redirection.
  Do not enable packet or dependency logging in this worker.
- Stage the unmodified AMD64 `wintun.dll` next to the executable. The worker
  checks canonical paths, locks the file against writes and deletion, then
  checks its size and digest. The `tun` feature `verify_binary_signature`
  enables WinTrust, signer and loaded-file checks in `wintun-bindings`.
  The Sail branch passes the absolute path under the checked working directory
  to `tun`. The Shadowsocks builder starts resolution at that directory.
  Recheck that behavior before changing versions.

[Official signed Wintun release](https://www.wintun.net/) and
[0.14.1 archive](https://www.wintun.net/builds/wintun-0.14.1.zip)

| Artifact | SHA-256 |
| --- | --- |
| ZIP | `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51` |
| `wintun/bin/amd64/wintun.dll`, 427552 bytes | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

The ZIP's `wintun/LICENSE.txt` governs the prebuilt DLL. Preserve the binary
and proprietary notices, distribute it only alongside software that uses
the permitted `wintun.h` API, and avoid implied endorsement. Review the
full license before redistribution. This crate contains no driver binary.

## Activation and recovery

1. Require one IPv4 default via an operational physical Wi-Fi or Ethernet
   adapter. Reject virtual uplinks, multiple defaults, existing public exceptions,
   a pre-existing relay host route, and address conflicts. This deliberately
   excludes networks with publicly addressed LANs and some managed networks.
   Verify that every relay uses the same gateway and physical interface.
   Probe both protocols on every selected endpoint concurrently. Require
   at least one authenticated response pair before creating the adapter.
2. Create a fresh Wintun interface at `198.18.237.1/30`. Add a
   [dynamic Windows Filtering Platform session](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)
   before inserting routes. One transaction blocks off-tunnel public IPv4
   transport and confines each relay IP to the original interface and its
   selected ports for each protocol. Each Shadowsocks port allows TCP and UDP.
   Hysteria2, TUIC and WireGuard ports allow UDP only. VLESS, Trojan,
   VMess, AnyTLS, Sail, HTTP and SOCKS ports allow TCP only, including
   encapsulated datagrams, even on a shared IP.
   The guard blocks the complement of each set
   using [inclusive ranges](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_range0)
   and [integer conditions](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types).
   **Disconnect before SSH, provisioning or other management on a selected VPS.**
   Exceptions apply machine-wide. Other applications can also send to these
   exact relay ports, including those of standby channels.
3. Preserve existing local routes. Block external IPv6 transport while
   connected, including NAT64, while retaining loopback, ULA, link-local and
   multicast. IPv6 has no relay path. Configure
   [per-adapter DNS](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings)
   at `1.1.1.1`, metric 1 and MTU 1400 only on Wintun. Off-tunnel port 53
   is blocked, including local resolvers. LAN-only DNS names may fail. These
   rules cover ordinary host transport, with no inspection of application
   protocols such as DNS-over-HTTPS or traffic forwarded for other machines.
4. Insert one `/32` per relay IP via the original gateway, then `0.0.0.0/1`
   and `128.0.0.0/1` on Wintun. Verify the selected paths. Use a fresh TCP
   socket and one of the channel's UDP sockets reserved before route insertion.
   Verify separate random echoes from the relay's synthetic `192.0.2.1:1`
   endpoint. Retry once with a spare UDP source before moving to another
   authenticated candidate. Recheck routes, publish the first status
   and send `ready`. If all candidates fail during startup, roll back.
   No third-party connectivity check runs. The pinned single-server balancer
   skips initial and periodic external probes. Readiness covers the tunnel
   round trip. It does not establish public DNS availability or exit reachability.
5. Every ten seconds check the filtering session, interface and route choices
   and renew all [60-second route lifetimes](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2).
   A changed topology or failed renewal ends the session. Checks continue
   during relay outages, independent of probe retries. Each wake handles
   cancellation and maintenance before polling the TUN packet loop.
6. Send or drop the shutdown sender on user disconnect or parent loss, then
   await `run`. Rollback removes successful inserts in reverse order after
   checking route identity, metric, protocol and lifetime. It closes the
   filter session and drops the adapter with its DNS configuration. Cleanup
   errors surface as `Error::Cleanup`. Cancellation interrupts async waits.
   Synchronous driver and system calls may take longer, so supervise the
   worker process independently.

Normal networking resumes after disconnect or worker loss. There is no
persistent kill switch. On a crash, dynamic filters are scoped to the process,
and any surviving route leases can take up to 60 seconds to expire. Wait for
expiry and inspect adapter and route state before retrying. Never clear the
machine route table or reset unrelated interfaces. Windows may retain the
installed driver package.

## Live channel selection

The [selector](src/pool.rs) waits ten seconds between healthy rounds.
Each direct probe uses a five-second deadline for both encrypted echoes.
Each selected candidate has one eight-second deadline for selection and
verification through Wintun. Normally the first attempt has up to four
seconds. On error or timeout, try a spare UDP source from the same channel
with the remaining time. After a failed TUN round, or with only one usable
source, give one attempt the full deadline. This limits socket consumption
during a prolonged outage. Each attempt opens a new TCP connection and
requires both TCP and UDP to echo their own new random challenges. Late
replies cannot confirm a later attempt.
When every channel fails **after readiness**, the worker retains the adapter,
filters and routes. The only possible data path is still an approved
encrypted channel. It retries after 2, 4,
8, 16 and then 30 seconds between rounds. Recovery needs no new consent.

| Mode | Selection while the current channel works |
| --- | --- |
| Quality | Lowest combined probe time. Change after the same candidate wins by at least 20 ms and 20% for three consecutive rounds. |
| Priority | First healthy channel in request order. Return to an earlier channel after three consecutive wins. |
| RoundRobin | Rotate to the next healthy channel on the first round at least 60 seconds after the last confirmed selection. |

### Managed Sail and mixed pools

The [packet bridge](src/packets.rs) receives selection requests by index
into the validated, ordered pool. Each attachment has a single fixed outbound
and bounded queues of 256 IP packets in each direction. The client owns no OS
routes, DNS or adapters. The Windows worker pumps whole IPv4 packets between
the adapter and the embedded stack. Health checks still traverse Wintun.
Traffic can reach a directly authenticated candidate during verification.

An ordinary successful round keeps the attachment. An attached WireGuard
peer uses its live client for both direct challenges. A separate probe
socket would take over the relay's return path. Duplicate relay keys are
rejected even on different ports. After a failed live probe the bridge
retires that client before the next handshake.

On a change, or a retry
after a failed round, the worker stops pumping and awaits detachment and
shutdown before attaching the new stack. **Existing TCP connections and UDP
associations can break**, including on switches between two VLESS relays.
The host retains its WFP transaction and leased routes throughout.
Missing or failed attachments cannot send directly. There is no direct
outbound or external fallback in the embedded configuration. If clean
retirement of a stack cannot be confirmed, the worker refuses further
selections. After readiness it reports an outage and keeps renewing the
guarded routes until disconnect or a failed host check. During disconnect
the worker awaits engine shutdown before removing host state. An unconfirmed
stop reports a cleanup error.

### Shadowsocks-only pools

[Proxy](src/proxy.rs) keeps exactly one server in the shared
`PingBalancer`. In version 1.25.0, an empty balancer can connect directly
and multiple entries can trigger external checks. Replacing the sole entry
via `reset_servers` affects new TCP connections and new UDP associations
only. Existing flows can stall or break. Rotation is periodic. It cannot
combine channel bandwidth or guarantee distribution per connection.
Only candidates that passed both direct probes are installed. During their
TUN check they can already receive new flows.

### Probe sockets

The pinned Shadowsocks engine caches UDP associations by source address and port for
up to five idle minutes. Rebinding a previously used port could test a
different relay. In both paths, before activating routes the worker binds 13 UDP probe
sockets per channel to the TUN address and holds them until teardown
(78 sockets at six channels). A partial reservation aborts setup.
Keep the successful socket for the next round. If a direct probe fails,
skip TUN verification for that channel and remember to advance its socket
on the next selection, even if it spends several rounds on standby.

An entry relay can still be pinned to the previous exit session for 120
seconds after the last valid response. Twelve spares cover one change per
ten-second healthy round over that interval. Rotation affects only health
probes. It cannot repair an application's existing UDP association.

With multiple channels a UDP packet queued near a timeout can be dispatched
after a switch and bind the old source to the new relay. Quarantine each
unconfirmed source for 310 seconds, including ten seconds of margin beyond
the 300-second idle cache in `shadowsocks-service` 1.25.0. Recheck
`DEFAULT_UDP_EXPIRY_DURATION` and `src/local/net/udp/association.rs` on
dependency upgrades. Rapid failures may exhaust a channel's reserve. Skip
that candidate without changing the balancer until a source becomes usable.
If none qualify, report no active channel and continue normal backoff after
readiness. A single-channel tunnel has no cross-channel dispatch risk.

The encrypted TCP connection from the TUN engine to each selected relay
uses `TCP_NODELAY`, including after a switch. This lets the engine send
the last fragment of a request immediately. The application and the TUN
engine still control acknowledgments on their own TCP connection.

`PoolStatus` carries a zero-based active index, a health bit per requested
channel, elapsed milliseconds for the active channel's parallel TCP and UDP
probes, and a count of confirmed channel changes. A set bit means the two
direct probes passed and no TUN check failed for that channel this round.
Standbys need a TUN check when selected. An outage reports no active index,
no latency and a zero mask. Probe time does not measure throughput or
general internet availability.

## GeoRU preview

The Windows worker still runs a full tunnel. [Preview](src/split.rs) evaluates
numeric TCP or UDP destinations in memory. Selecting a fresh [GeoRU
snapshot](../geo/) explicitly enables the simulation for that image. A missing,
expired or future image gives no RU exceptions. Registration with an RU holder
does not establish where a machine is located.

- `ru_direct` is a candidate for a future exception. The running guard still
  covers these addresses. No per-range routes, lease renewals or WFP filters
  are added. A refresh cannot change a preview already in progress.
- Local policy and external IPv6 blocking are preserved. The configured relay
  IP is reserved. The probe, adapter subnet, tunnel DNS server and supplied
  control addresses cannot qualify. Public ports 53, 853, 5353 and 5355,
  plus UDP 784 and 8853, stay in the tunnel. Port 53 to local resolvers is
  blocked. [DoH may share HTTPS connections](https://www.rfc-editor.org/rfc/rfc8484.html#section-8.1).
  An IP and port alone cannot distinguish arbitrary DoH from other HTTPS.
- Lookup checks the clock supplied by the caller and binary searches both
  sorted control addresses and GeoRU ranges. It allocates nothing and takes
  no locks. The updater and the preview stay outside the packet loop.

### Conditions for a live Windows implementation

1. Require owner consent for the exact snapshot and relay at Connect, in
   addition to UAC. Version both authenticated pipe hops together. Bound the
   frame size before allocation and validate mode, version, digest, ranges,
   freshness and protected addresses again in the worker. Reject partial,
   stale, conflicting or unknown frames before activation. WMW4 currently
   carries only the full-tunnel request.
2. Keep the relay host routes and two Wintun defaults. An ACL
   and [outgoing interface selection](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
   alone cannot authorize physical egress. The current [outbound transport
   layer](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)
   lacks an application ID condition. Require independently verified worker
   identity at ALE and a bounded transport exception tied to the exact socket,
   protocol, local and remote addresses and ports, and verified physical
   interface. Recheck each UDP destination. Review [filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
   so DNS, relay and third-party blocks still win. Keep management and
   resolver traffic protected, including encrypted DNS, before enabling this.
3. Revoke exceptions before socket reuse, on expiry or topology change, and
   during cancellation or rollback. Never open a direct path on a relay
   error. On a disposable Windows machine verify both interfaces with synthetic
   traffic, including prebound sockets, port reuse, mixed UDP destinations,
   VPN loss, failed filter installation, parent loss, worker crash, route
   expiry and reconnect. Verify cleanup independently of echo success.

## Checks

From the workspace root with Rust 1.96.0, run the following in isolated CI.

```sh
cargo fmt -p waymesh-tunnel --check
cargo clippy --locked -p waymesh-tunnel --all-targets -- -D warnings
cargo test --locked -p waymesh-tunnel
cargo test --release --frozen -p waymesh-tunnel split::tests::classification_load -- --ignored --nocapture
```

The release benchmark warms up and checks every batch against the expected
match count. Each case uses 21 batches of 50,000 shuffled lookups across
11,518 synthetic intervals with 0%, 50% or 100% membership. The full-mode
comparison uses the 50% input. Reported p50 and p95 are percentiles of batch
averages. Timing excludes parsing, clock reads for freshness, encryption,
sockets, WFP and Wintun. There is no CI latency threshold.

Measure tunnel throughput, UDP loss, CPU, peak memory and connection latency
separately under concurrent flows and reconnects. In the pinned
`shadowsocks-service` 1.25.0, `src/local/tun/tcp.rs` allocates four buffers
of 128 KiB per TCP connection by default and scans the socket set in the
poll loop. Resident memory needs separate measurement. UDP
associations can reuse one socket for multiple destinations
(`src/local/net/udp/association.rs`).

Tests use synthetic routes, virtual time and a fake network. Linux and
Windows tests also replace the real pinned balancer entry and inspect both
protocol handles. The [loopback packet tests](src/packets/tests.rs) drive
Sail's packet stack through an in-memory adapter. They check TCP and UDP
across manual switches between each managed protocol and all three
Shadowsocks methods, plus automatic failover with VLESS and WireGuard.
The mixed priority test stops AnyTLS, checks new flows on Shadowsocks
and requires three healthy rounds before returning to AnyTLS. When both
health checks fail, a separate TCP and UDP exchange still reaches the
encrypted Shadowsocks listener and leaves the direct sockets untouched.
The test then stops both relays and verifies recovery on the same adapter.
The [worker tests](../worker/README.md) reuse these packet fixtures after
IPC decoding. None of these tests load Wintun or edit machine settings.
A separate disposable Windows machine
is required to validate installation, real TCP and UDP, DNS selection,
IPv6 blocking, LAN access, driver teardown and crash recovery. Check
per-host exceptions on both interfaces, including different ports on the
same host, lost UDP only, all relays down for longer than a route lease,
recovery and cancellation during a switch.
