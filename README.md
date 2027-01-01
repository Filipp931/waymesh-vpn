# Waymesh VPN

Waymesh connects through a relay on your own Linux VPS or a dedicated
[pair of VPSs](#two-server-channel). Windows x64 can also switch between
[2–6 verified channels](#windows-channel-pool). [Android, iPhone and Mac](#android-iphone-and-mac)
use a separate single-channel profile per device. Both single-server and
two-server channels support TCP and UDP.
The [Windows package](docs/packaging.md) includes the browser console,
Linux relay and Wintun DLL in one executable. **VPN** can install and remove
the relay over SSH. Connecting creates a temporary Windows adapter and
changes routes, DNS and traffic filters for the session.

Use **VPN** to set up a live path and choose a channel. **Routes** is a
separate simulator. Try [Outages & versions](apps/vpn/README.md#outages--versions)
to preview an update with only one entry and one exit online.
The live Windows tunnel uses the channels selected in **VPN**. The planner's
policies, traffic weights, simulated failures and [GeoRU preview](#georu-preview)
have no effect on it.
**Access** manages membership and device approval independently of live relay keys.

The [VPS replacement guide](docs/replacement.md) shows how a device can
discover a replacement over HTTPS and switch new connections after checking
the new path. Separate libraries implement signed directories, migration
decisions and [Sail TCP streams](engines/sail/README.md) through policy-selected
Shadowsocks 2022 servers. The console does not run this workflow. Sail tests
use Linux amd64 loopback, temporary keys and local servers.

## Windows quick start

1. [Download and verify the Windows x64 package](docs/packaging.md). Extract
   it to a private folder on a local fixed drive. Double-click `vpn.exe` as
   a regular user. Create an owner password of at least 15 characters at the
   hidden prompt and sign in at the loopback address in the console window.
2. In **VPN**, choose **This PC**. For a single-server channel, enter the
   public IPv4 of your Debian 12+ or Ubuntu 24.04+ x86-64 VPS with systemd.
   Compare the entire SSH fingerprint with your provider's console.
   Confirm it only if it matches, then enter the root login.
3. Choose **Check server**. Review the local checks. For a busy port,
   choose a suggested alternative and recheck. Package installation
   requires separate approval. Allow TCP and UDP on the chosen VPN port
   on the VPS and at the provider. Waymesh leaves firewall rules unchanged.
4. Choose **Install & connect**. Waymesh deploys the relay and checks both
   protocols before requesting Windows elevation. Check the executable in
   the prompt. Wait for **VPN connected** and keep the console window open.
5. Choose **Disconnect** and wait for confirmation before checking a relay,
   changing installations or closing the console. Disconnect leaves the VPS
   running. **Remove** requires fresh SSH credentials. If removal is
   unconfirmed, inspect the VPS and retry **Remove**. The console keeps the
   encrypted key and blocks reinstallation on that port until confirmation.

### Server checks and interrupted setup

**Check server** reads the OS, permissions, systemd, available space, paths,
utilities, TCP and UDP sockets and local UFW rules. It reserves no ports.
An unknown UFW result needs manual review. Local checks cannot establish
reachability from your device. If a port is busy, review the proposed
replacement before accepting it. Waymesh checks the revised plan again.

If tools are missing, review the [package list and APT requirements](crates/provision/README.md#local-checks-and-packages).
Installing packages and refreshing indexes need separate approval. APT may
install dependencies and has no automatic rollback. Check APT and dpkg after
an interrupted package operation.

After you confirm the fingerprint, Waymesh saves the settings on this PC.
Earlier edits remain in the current tab. If interrupted, sign in again and
review **VPN**. An accepted operation can still finish after a tab closes.
Wait for its result. Choose **Continue installation** on the saved plan or
unfinished channel. Verify SSH again and enter fresh credentials. Package
approval and connection choices are never restored. Confirmed services are
checked without uploading them again. If a channel is already verified,
choose **Connect** or **Get profile**. See [restart and recovery details](apps/vpn/README.md#inventory-and-restart-behavior).

### Two-server channel

Traffic goes from your device through **Entry A** to **Exit B** and then to
the destination. A has no direct fallback. In **Advanced settings**, prepare
**Exit B** first. Allow TCP and UDP to its port only from the public IPv4 of
A, including at the provider. B checks its local listeners and waits.

Choose **Set up entry A** beside B. Verify A independently. The console
checks both transports through A to B. Only A can be selected in a desktop
pool or issued in a device profile. Each exit serves one entry. After an
interruption resume the same pair. See [pairing and removal](apps/vpn/README.md#two-server-channel).

### Multiple channels

For [multiple channels](apps/vpn/README.md#multiple-channels), open **Advanced
settings** under **This PC**. Choose a preset of 1, 3, 6 or 12 channels or
customize a batch of up to 16 on one VPS. Each needs its own TCP and UDP port
and uses one Shadowsocks 2022 cipher (AES-256-GCM, AES-128-GCM or
ChaCha20-Poly1305). You can keep many channels installed and connect one
Windows tunnel at a time. For **Phone or Mac**, AES-256-GCM keeps the v1
profile. The other ciphers require a native app that supports
[v2 profiles](mobile/core/README.md#device-profiles).

### Windows channel pool

In **VPN → Channel pool**, select 2–6 verified **This PC** channels, arrange
them in order and choose **Connect pool**. Approve the Windows prompt.
Channels on one VPS share its network and fail together if the host goes down.

| Mode | How the worker selects a channel |
| --- | --- |
| Quality | Starts with the fastest authenticated TCP and UDP check. Switching away from a working channel requires the same challenger to lead by at least 20 ms and 20% for three consecutive rounds. |
| Priority | Prefers the first healthy channel in your list. Returns to an earlier one after three consecutive wins. |
| Rotation | Tries the next healthy channel on the first round at least 60 seconds after the last selection. |

All modes can switch on failure without replacing the Wintun adapter.
The worker selects one channel for new TCP connections and UDP associations.
Existing flows stay on their original path and can stall or break. Rotation
does not combine bandwidth. A candidate can receive traffic during its
Wintun check. The worker reports it as active only after both protocols pass.
The displayed time measures the authenticated check of the selected path.
It cannot establish general internet reachability or application latency.

If no channel works at startup, the worker rolls back. If all channels fail
after connection, the worker keeps the routes and filters while retrying.
See [pool status and recovery](apps/vpn/README.md#channel-pool).

### Windows routing limits

The [Windows tunnel](crates/tunnel/README.md) requires Windows 10 version
2004 or later and one physical Wi-Fi or Ethernet IPv4 default route.
It carries IPv4 TCP and UDP, preserves local routes and blocks external IPv6
while connected. The physical interface exceptions cover the selected TCP
and UDP ports on each relay IP, including standbys. Other applications can
also use these exceptions. There is no persistent kill switch. CI does not
exercise a live VPS, Windows elevation, the driver or host networking. Read the
[setup and recovery instructions](apps/vpn/README.md#set-up-a-live-relay)
before using it.

### GeoRU preview

In **Routes → GeoRU**, enter a numeric IP, port and protocol to preview the
decision locally. The preview never connects to that destination. An RU
match describes IPv4 registration in RIPE NCC records. It cannot establish
physical location or open a direct route through the Windows filters.

Double-clicking the Windows app enables daily HTTPS checks against RIPE NCC
and its APNIC mirror. Each sees the requester's egress IP. Set
`WAYMESH_GEORU_MANUAL=1` before launch to disable automatic checks.
`vpn serve` defaults to manual updates. The [GeoRU updater](apps/vpn/README.md#georu)
runs while the console is open, independently of the tunnel worker. A release
expires 72 hours after publication.

## Android, iPhone and Mac

In the Windows console, choose **VPN → Phone or Mac**. Use a separate port
and key for each device. After **Install & verify**, choose **Get profile**
and transfer the private `.waymesh` file to that device. In Waymesh, choose
**Import profile**, check the relay address and select **Connect**. No external
VPN client is required.

- [Android 13+](mobile/android/README.md) has an ARM64 test APK in successful
  main builds of the [Android workflow](.github/workflows/android.yml). Each
  build uses a temporary debug signing key. Keep your profile safe because
  switching builds may require uninstalling the previous app.
- [iPhone and Mac](mobile/apple/README.md) target iOS 17+ and macOS 14+ on
  Apple silicon. CI builds unsigned apps. To run one on a device, sign both
  the app and its packet tunnel extension in Xcode with your Apple Developer team.

The [shared core](mobile/core/README.md) forwards IPv4 TCP and UDP and drops
captured IPv6. There is no kill switch. CI does not verify live device routing.

## Run the development console

Use Rust 1.96.0 and a native C toolchain for bundled SQLite. The binary
embeds the UI. Run build commands from the workspace root. On Windows,
use the x64 Native Tools Command Prompt for Visual Studio with MSVC installed.

A plain `cargo build --release --locked -p vpn` omits the Linux relay
and Wintun payloads. Use the [packaging workflow](docs/packaging.md) for
deployment and Windows connectivity. [Windows setup](apps/vpn/README.md#windows-desktop)
covers restarting and optional launch at sign-in.

**Command line.** For a new installation, run both commands below.

```sh
cargo run --release --locked -p vpn -- init
cargo run --release --locked -p vpn -- serve
```

Set an owner password of at least 15 characters at the hidden prompt. Open the
printed address, normally [http://127.0.0.1:8787](http://127.0.0.1:8787).
Use Ctrl+C to stop the server. On subsequent runs, use only `serve`. Both
commands accept `--data-dir DIR` after the subcommand. Use the same private
directory outside the checkout for both.

1. Select the `family` group in Routes. The [example policy](crates/policy/examples/route.json)
   splits 100 simulated flows 70/30 between the two entries.
2. Simulate a failure of channel 3. Traffic moves to channel 4 in the preview.
   Fail both exits to see the policy deny all 100 flows. Clear the failures
   to return to the saved policy.
3. In Access, create a group and a person. Open their invitation in another
   browser profile on the same machine. Submit the request, review it in the
   owner console and refresh the device page after approval or revocation.

## Security and recovery

- Keep the owner listener on loopback. Another machine needs a dedicated
  HTTPS proxy for the [guest listener](apps/vpn/README.md#optional-guest-endpoint).
  Never forward the owner port.
- Handle invitations as secrets. Verify the requester independently. A signed
  claim proves control of a key. The browser reports the device model and OS.
  Revocation blocks future guest profile requests. Guest profiles contain
  membership metadata only.
- An exported `.waymesh` device profile contains a live bearer key. Transfer
  it privately, never publish or commit it, and delete temporary copies.
  Remove the corresponding relay to revoke all copies. Access revocation
  has no effect on this key. Desktop keys cannot be exported through the UI.
- Restrict access to the data directory. The live SQLite database is
  **unencrypted**. Store encrypted backups separately from the recovery key.
  Retain the latest trusted checkpoint and network UUID independently so you
  can detect stale backups. Follow the [restore procedure](apps/vpn/README.md#recovery).

## Workspace

The packaged app runs without Docker or Node.js.

- [apps/](apps/) contains the console and relay. The console embeds [ui/](apps/vpn/ui/)
  and keeps its Playwright tests in [tests/ui/](apps/vpn/tests/ui/).
- [crates/](crates/) contains shared Rust libraries. Each package keeps unit tests
  under `src/` and integration tests and fixtures under `tests/`.
- [engines/sail/](engines/sail/) and [mobile/core/](mobile/core/) have their own
  Cargo workspaces. Native tests stay with the [Android](mobile/android/) and
  [Apple](mobile/apple/) apps.
- [docker/](docker/) holds the Linux build for the root workspace.
  [scripts/ci/](scripts/ci/) contains packaging and license tools.
  [tests/smoke/](tests/smoke/) checks the built image.

| Component | Responsibility |
| --- | --- |
| [Console](apps/vpn/README.md) | Local CLI, embedded UI, HTTP API and [browser enrollment](apps/vpn/ui/DEVICE.md) |
| [Provisioning](crates/provision/README.md) | Pinned SSH login, read-only inventory, approved packages, installation, rollback and removal |
| [Relay](apps/relay/README.md) and [link](crates/link/README.md) | Linux Shadowsocks 2022 service, endpoint configuration and authenticated TCP and UDP checks |
| [Worker](crates/worker/README.md) and [tunnel](crates/tunnel/README.md) | Windows elevation, protected staging, Wintun, routing and teardown |
| [GeoRU](crates/geo/README.md) | IPv4 registration data, local cache and desktop refresh for route previews |
| [Access](crates/access/README.md) | Owner authentication, groups, device proofs, revocation and backups |
| [Policy](crates/policy/src/route.rs) | Deterministic path selection within an authorized group |
| [Distribution](crates/distribution/README.md) | Signed server directories, HTTPS mirror selection and local freshness checks |
| [Migration](crates/migration/README.md) | Per-device verification, session tracking, retirement and rollback decisions |
| [Replication](crates/replication/README.md) | [Owner-signed snapshot delivery](crates/replication/OWNER.md), fenced writers and Raft. The console uses a single local store. |
| [Sail](engines/sail/README.md) | Independent Rust workspace for outbound TCP. Its caller supplies trusted policy, health and channel keys. |

## Development checks

The root workspace also builds the replication library. Its protobuf dependency
compiles bundled C++ on Linux and macOS. Install a C++ compiler, Make and GNU
Autotools there. On Windows use the MSVC C++ build tools.

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-features
```

Browser tests start temporary instances of the embedded console. With Node.js 24
and npm installed, rebuild the binary after changing UI assets.

```sh
cargo build -p vpn --locked
npm install --no-save --no-package-lock --ignore-scripts --no-audit --no-fund playwright@1.62.1
npx playwright install chromium
node --test apps/vpn/tests/ui/*.browser.cjs apps/vpn/tests/ui/*.test.cjs
```

On a fresh Linux runner use `npx playwright install --with-deps chromium` to
install the required system libraries as well.

## Sail library checks

The root Cargo commands skip `engines/sail`. Run its separate CI check from
the repository root with Docker BuildKit and Linux containers.

```sh
docker build --platform linux/amd64 --progress plain -f engines/sail/Dockerfile.test .
```

Setup uses a Rust 1.96.0 image pinned by digest, installs native tools from
Debian Bookworm and fetches dependencies with the library's own lockfile.
CI checks the resolved Sail features for the library and tests separately.
Compilation and tests run as an unprivileged user with only loopback
available. The suite sends a TCP echo through two local hops and checks
that a failed hop or wrong key blocks delivery. Separate tests keep a stream
open during replacement and exercise graceful and forced shutdown.

The Sail job publishes no binaries. See the [dependency review](engines/sail/README.md#dependency-and-release-review)
before considering redistribution.

## Docker smoke test

With Docker in Linux container mode and Bash, run the same check as CI.

```sh
docker build -f docker/Dockerfile -t waymesh-vpn:local .
bash tests/smoke/smoke-docker.sh waymesh-vpn:local
```

The image runs as UID 10001 and exposes no ports. The check initializes
temporary state in memory, starts the console with external networking disabled
and expects HTTP 200 on the container's own loopback interface. Use the native
commands above for browser access from the host.
