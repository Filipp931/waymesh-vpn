# Waymesh VPN

Waymesh is a local console for managing device access and simulating multi-hop
VPN routes. You can compare routing policies, try link failures and approve or
revoke devices from a browser.

**The console simulates routing.** It opens no tunnels, provisions no
servers and makes no changes to system routes or DNS. Channel health and
traffic distribution in the console come from simulated inputs.

The [VPS replacement guide](docs/replacement.md) shows how a device can
discover a replacement over HTTPS and switch new connections after checking
the new path. Separate libraries implement signed directories, migration
decisions and [Sail TCP streams](engines/sail/README.md) through policy-selected
Shadowsocks 2022 servers. The console does not run this workflow. Sail tests
use Linux amd64 loopback, temporary keys and local servers.

## Run locally

Use Rust 1.96.0 and a native C toolchain for bundled SQLite. The binary
embeds the UI. Run build commands from the workspace root. On Windows,
use the x64 Native Tools Command Prompt for Visual Studio with MSVC installed.

**Windows desktop.** Build with `cargo build --release --locked -p vpn`,
then double-click `target\release\vpn.exe`. The default launch asks you to
set an owner password on first use and opens the local sign-in page in your
browser. Keep the console window open. [Windows setup](apps/vpn/README.md#windows-desktop)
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
  Revocation blocks future profile requests. Profiles contain policy metadata
  and confer no network connectivity.
- Restrict access to the data directory. The live SQLite database is
  **unencrypted**. Store encrypted backups separately from the recovery key.
  Retain the latest trusted checkpoint and network UUID independently so you
  can detect stale backups. Follow the [restore procedure](apps/vpn/README.md#recovery).

## Workspace

| Component | Responsibility |
| --- | --- |
| [Console](apps/vpn/README.md) | Local CLI, embedded UI, HTTP API and [browser enrollment](apps/vpn/ui/DEVICE.md) |
| [Access](crates/access/README.md) | Owner authentication, groups, device proofs, revocation and backups |
| [Policy](crates/policy/src/route.rs) | Deterministic path selection within an authorized group |
| [Distribution](crates/distribution/README.md) | Signed server directories, HTTPS mirror selection and local freshness checks |
| [Migration](crates/migration/README.md) | Per-device verification, session tracking, retirement and rollback decisions |
| [Replication](crates/replication/README.md) | Separate library for fenced writers and Raft replication. The console runs on a single local store. |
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
node --test apps/vpn/ui/board.browser.cjs apps/vpn/ui/invite.test.cjs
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

CI publishes no binaries. See the [dependency review](engines/sail/README.md#dependency-and-release-review)
before considering redistribution.

## Docker smoke test

With Docker in Linux container mode and Bash, run the same check as CI.

```sh
docker build -t waymesh-vpn:local .
bash .github/smoke-docker.sh waymesh-vpn:local
```

The image runs as UID 10001 and exposes no ports. The check initializes
temporary state in memory, starts the console with external networking disabled
and expects HTTP 200 on the container's own loopback interface. Use the native
commands above for browser access from the host.
