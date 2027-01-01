# Windows x64 CI package

After a push to `main`, open the successful **CI** run for the commit in
GitHub Actions. Download **waymesh-windows-x86_64** within seven days.
The archive contains one executable, `vpn.exe`, alongside `SHA256SUMS.txt`
and `notices/`. Preserve those notices when transferring the package.

Compare the executable's hash with the entry in the manifest.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\vpn.exe
Get-Content -LiteralPath .\SHA256SUMS.txt
```

The checksum detects corruption. Verify the repository, workflow run and
commit independently. The executable itself is unsigned. The embedded
Wintun DLL retains its upstream signature. See the [Windows instructions](../apps/vpn/README.md)
before launching or authorizing elevation.

## Build and verification

The [workflow](../.github/workflows/ci.yml) runs Linux, macOS and Windows
checks, browser tests and the container smoke test. The Linux image and
[relay](../apps/relay/README.md) use the Rust 1.96.0 Bookworm image pinned
in the [Dockerfile](../docker/Dockerfile). Cargo fetches locked dependencies.
Compilation and Linux Rust tests run as UID 10001 without external networking.
The separate Sail workspace supplies no package inputs.

1. The Linux job verifies a release x86-64 ELF and transfers it with its
   notices as **waymesh-relay-linux-x86_64**, retained for one day.
   The Windows job takes the artifact ID and SHA-256 from the same run.
2. The [packaging script](../scripts/ci/package-windows.ps1) downloads the
   [official Wintun 0.14.1 archive](https://www.wintun.net/), verifies
   the ZIP hash before extraction, then checks the AMD64 DLL size, hash,
   Authenticode status and publisher. It copies `wintun/LICENSE.txt`
   verbatim and checks the copy. See the [pinned hashes](../crates/tunnel/README.md).
3. Cargo builds `vpn` for `x86_64-pc-windows-msvc` with absolute
   `WAYMESH_RELAY_PATH` and `WAYMESH_WINTUN_PATH` inputs. These are build
   inputs only. A plain development build without them lacks the packaged
   relay and driver. No extra VPN core download is needed at runtime.
4. The job checks the AMD64 PE header and verifies both exact payloads
   inside the final executable. Its only smoke command is `vpn.exe --version`.
   [Notices](../scripts/ci/notices.py) include the Rust library, resolved Cargo
   dependencies, license texts and source links. CI uploads an Actions
   artifact. It creates no GitHub Release.

Packaging does not exercise elevation, SSH installation on a VPS, Wintun
loading, DNS, routes, firewall changes or live traffic. These require
separate testing in a disposable environment. Build inputs are pinned,
but compiler output can vary with the Windows runner and native tools.

## Linux checks

Run from the root with Docker BuildKit and Linux amd64 containers.

```sh
docker build -f docker/Dockerfile --platform linux/amd64 --target check --output type=cacheonly --progress plain .
docker build -f docker/Dockerfile --platform linux/amd64 --target relay --output type=local,dest=target/relay .
docker build -f docker/Dockerfile --platform linux/amd64 --tag waymesh-vpn:ci .
bash tests/smoke/smoke-docker.sh waymesh-vpn:ci
```

The `check` target runs rustfmt, Clippy and the full root workspace tests.
The smoke test uses temporary in-memory state and a read-only container.
The browser job exports the `console` target and passes its binary to
Playwright via `WAYMESH_BIN`.
