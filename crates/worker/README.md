# Windows session worker

The owner console stays unelevated. On x86-64 Windows, an explicit Connect
request starts one foreground session using the same packaged `vpn.exe`.
Use a trusted local executable on a fixed drive. Network shares, redirected
directories, hard-linked binaries and an already elevated console are
unsupported. Keep UAC enabled and check the executable shown by Windows.

## Build and launch

For a packaged Windows build set `WAYMESH_WINTUN_PATH` to an absolute path
to the original AMD64 DLL described in the [driver guide](../tunnel/README.md).
The build checks 427552 bytes and SHA-256 before embedding the bytes unchanged.
The tunnel verifies the pinned DLL and its signature before use. The DLL's
signature does not authenticate the application. Review the release artifact
and its provenance separately. Omitting the build input disables Connect.
There is no runtime DLL download or path override.

Call `worker_main_or_none()` before CLI parsing, logging and Tokio setup.
A normal desktop or `serve` launch pins the image and its directory chain.
`available()` reports whether that launch can request elevation. It does
not predict UAC approval, driver availability or route compatibility.

1. `run_channels(endpoints, mode, shutdown, ready, status)` accepts one to six
   ordered `waymesh_engine::ChannelEndpoint` values. The Shadowsocks wrappers
   `run(endpoint, shutdown, ready)` and `run_pool(endpoints, mode, shutdown, ready, status)`
   share the same path. Each connection requests Windows consent with
   [ShellExecuteExW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shellexecuteexw).
   The bootstrap starts with System32 as its working directory. Cancelling
   while the dialog is open closes the session pipe. The Windows prompt may
   remain until dismissed.
2. The bootstrap creates a fresh `Waymesh` directory under the native Program
   Files known folder. Only Administrators and SYSTEM receive access. The
   volume must support persistent ACLs. The bootstrap refuses any existing
   entry, writes only new files, verifies both hashes and keeps the files
   open against writes and deletion. It starts the verified `vpn.exe` copy
   from that directory with a minimal environment. This process alone
   calls [the tunnel](../tunnel/README.md). No service or startup task is installed.
3. Each launch uses a separate single-instance
   [local named pipe](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
   A random pipe identifier and the parent's PID are public routing data.
   The controller checks the connected client against the live process it
   started. The child checks the pipe server's PID, parent token elevation,
   process image and matching SHA-256. Remote connections are disabled and
   clients request anonymous impersonation level. Local Administrators and
   the original console process are trusted.
4. Both authenticated hops use `WMW4`. Stale versions including WMW3 fail
   closed. A six-byte header holds the version,
   selection mode and count. Each of 1–6 ordered records contains a numeric
   IPv4, port and method code. Shadowsocks methods 1–3 carry exactly 24 or
   44 padded base64 characters according to the method. Codes 4–13 select
   VLESS, Trojan, VMess, Hysteria2, TUIC, AnyTLS, Sail, HTTP, SOCKS and
   WireGuard in that order. Each carries
   a two-byte big-endian length and up to 4096 bytes of canonical
   [private client JSON](../engine/README.md). Check the length before
   allocating and require the same protocol and endpoint in the JSON and
   record. VLESS still omits the protocol field.
   A final marker closes the request (24,637 bytes maximum).
   Both peers check the whole list, including cross-protocol duplicate endpoints,
   duplicate WireGuard peers, desktop address exclusions and keys. Credentials stay off the command
   line, environment, disk configuration and logs.
   Readiness requires a valid initial report after authenticated TCP and
   UDP checks. Nine-byte readiness and update frames carry a one-based
   selected index (zero during outage), health bits, elapsed probe
   milliseconds and a cumulative switch count. The first channel uses bit
   zero. The bootstrap forwards the initial report before reading a queued
   update. A different channel after outage requires an increased switch
   count unless the counter has saturated. Stop, completion and failures
   use one-byte codes. Each hop drains reports crossing a stop request
   before accepting completion. Even an early stop keeps the pipe open
   until the controller releases its end or the final deadline expires.
5. Send or drop the shutdown sender and await `run`. Pipe loss, malformed
   commands and parent exit request cooperative shutdown. The bootstrap
   waits for the dedicated process to exit and removes only its two files
   and empty directory. A timeout or cleanup error means teardown is
   unconfirmed. Blocking Windows calls can delay shutdown.

## Recovery

If a session crashed, follow [network recovery](../tunnel/README.md#activation-and-recovery)
before reconnecting. Windows may retain the driver package. A surviving
`Program Files\Waymesh` directory blocks a new session. Have an administrator
confirm that both helpers have exited and inspect the directory, owner,
permissions and hashes. The expected files are the exact packaged `vpn.exe`
and pinned `wintun.dll`. Remove only confirmed leftovers and the empty
directory. Leave unexpected entries, links or unrelated installations intact.

## Checks

Use the workspace root in an isolated Linux Docker container with Rust 1.96.0,
prefetched dependencies, MinGW and the Windows GNU target installed.

```sh
cargo fmt -p waymesh-worker --check
cargo test --locked --offline -p waymesh-worker
cargo clippy --locked --offline -p waymesh-worker --all-targets -- -D warnings
cargo clippy --locked --offline -p waymesh-worker --target x86_64-pc-windows-gnu --all-targets -- -D warnings
```

Tests use in-memory IPC streams, including mixed pools, oversized frames,
route mismatches and stale versions. On Linux the two-hop test checks the
complete WMW4 frame at each receiver for all three Shadowsocks ciphers and
every managed protocol in batches of at most six. Only then does the test
map the documentation IP to loopback, preserving the decoded port and
credentials. Each client must return both a UDP and a TCP challenge through
Sail's in-memory TUN before the test reports its index to the controller.
The [tunnel tests](../tunnel/README.md) exercise automatic selection separately.

Cross-compilation checks Windows bindings only. UAC approval and cancellation,
OS pipe permissions, staging conflicts, real driver startup and shutdown after
parent loss require separate validation on a disposable Windows machine.
