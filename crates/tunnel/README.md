# Windows tunnel

`waymesh_tunnel::run(endpoint, shutdown, ready)` owns one Wintun adapter, one
Shadowsocks 2022 relay and the temporary routing and filtering state. TCP and
UDP use the Rust `shadowsocks-service` 1.25.0 TUN engine and
the [method selected for the endpoint](../link/README.md). The process starts no third-party VPN executable.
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
  This matters because the pinned `tun` implementation starts resolution at
  the working directory. Recheck that behavior before changing versions.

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
   Authenticate the numeric relay directly over TCP and UDP.
2. Create a fresh Wintun interface at `198.18.237.1/30`. Add a
   [dynamic Windows Filtering Platform session](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)
   before inserting routes. One transaction blocks off-tunnel public IPv4
   transport and restricts the relay exception to its configured destination
   port and original interface. **Disconnect before SSH, provisioning or other
   management on the same VPS.** This is a machine-wide destination exception.
   Other applications can also send to the relay port.
3. Preserve existing local routes. Block external IPv6 transport while
   connected, including NAT64, while retaining loopback, ULA, link-local and
   multicast. IPv6 has no relay path. Configure
   [per-adapter DNS](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings)
   at `1.1.1.1`, metric 1 and MTU 1400 only on Wintun. Off-tunnel port 53
   is blocked, including local resolvers. LAN-only DNS names may fail. These
   rules cover ordinary host transport, with no inspection of application
   protocols such as DNS-over-HTTPS or traffic forwarded for other machines.
4. Insert the relay `/32` via the original gateway first, then `0.0.0.0/1`
   and `128.0.0.0/1` on Wintun. Verify the selected paths. Bind fresh TCP
   and UDP sockets to the TUN address and verify separate random echoes from
   the relay's synthetic `192.0.2.1:1` endpoint. Only then send `ready`.
   No third-party connectivity check runs. The pinned single-server balancer
   skips initial and periodic external probes. Readiness covers the tunnel
   round trip. It does not establish public DNS availability or exit reachability.
5. Every ten seconds check the filtering session, interface and route choices
   and renew the three [60-second route lifetimes](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2).
   A changed topology or failed renewal ends the session. A silent relay
   outage can stall traffic until the worker is stopped.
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

## Checks

From the workspace root with Rust 1.96.0, run the following in isolated CI.

```sh
cargo fmt -p waymesh-tunnel --check
cargo clippy --locked -p waymesh-tunnel --all-targets -- -D warnings
cargo test --locked -p waymesh-tunnel
```

Tests use synthetic routes and a fake network on every platform. They never
load Wintun or edit machine settings. A separate disposable Windows machine
is required to validate installation, real TCP and UDP, DNS selection,
IPv6 blocking, LAN access, driver teardown and crash recovery.
