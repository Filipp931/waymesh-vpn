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
Both programs link [waymesh-engine](../crates/engine/README.md), which enables
`all-endpoints` on [Sail](https://github.com/peakpassvpn/sail/tree/2aa6b8adc80b75f126764710d99eb61ae703a4e9)
with the upstream defaults off. The [root manifest](../Cargo.toml) pins the
btls and Quinn forks. The [separate adapter](../engines/sail/README.md) is
tested independently and supplies no package inputs.

1. The Linux job verifies a release x86-64 ELF and transfers it with its
   notices as **waymesh-relay-linux-x86_64**, retained for one day.
   The relay links BoringSSL statically and uses the system glibc,
   libgcc and libstdc++ runtimes on the Linux host.
   The Windows job takes the artifact ID and SHA-256 from the same run.
2. The [packaging script](../scripts/ci/package-windows.ps1) downloads the
   [official Wintun 0.14.1 archive](https://www.wintun.net/), verifies
   the ZIP hash before extraction, then checks the AMD64 DLL size, hash,
   Authenticode status and publisher. It copies `wintun/LICENSE.txt`
   verbatim and checks the copy. See the [pinned hashes](../crates/tunnel/README.md).
3. Cargo builds `vpn` for `x86_64-pc-windows-msvc` with absolute
   `WAYMESH_RELAY_PATH` and `WAYMESH_WINTUN_PATH` inputs. These are build
   inputs only. The package build sets `+crt-static` for this target to
   link the C and C++ runtimes into the executable. A plain development
   build without the payloads lacks the packaged relay and driver.
   No extra VPN core download is needed at runtime.
4. The job checks the BoringSSL static link directives, NASM configuration
   and AMD64 PE header, then verifies both exact payloads
   inside the final executable. MSVC `dumpbin /DEPENDENTS` checks direct
   imports for unexpected DLLs, including Visual C++ redistributables.
   The worker loads Wintun separately from the verified embedded copy.
   The only Windows smoke command is `vpn.exe --version`. CI uploads an
   Actions artifact. It creates no GitHub Release.

The [notice generator](../scripts/ci/notices.py) records the Rust library
and each binary's normal and build dependencies from frozen Cargo sources.
Registry links identify source archives. Git links include the resolved
revision and crate directory. Notices include Sail's workspace LICENSE and
THIRD_PARTY_LICENSES.md, btls's THIRD_PARTY and the BoringSSL submodule
revision and licenses. Upstream patches are in the linked btls-sys source.
The [protoc-bin-vendored license](../scripts/ci/licenses/protoc-bin-vendored-3.3.0.txt)
comes from the [workspace revision used by the published crates](https://github.com/stepancheg/rust-protoc-bin-vendored/blob/d7cc7356ead5b0efd14c415103406b2221a3f8fb/LICENSE.txt).
An unknown missing license or ambiguous source stops packaging. Review
redistribution rights independently before distributing a build.

Packaging does not exercise elevation, SSH installation on a VPS, Wintun
loading, DNS, routes, firewall changes or live traffic. These require
separate testing in a disposable environment. Build inputs are pinned,
but compiler output can vary with the runner and native tools.

## Native build prerequisites

Use Rust 1.96.0, Git, C and C++17 compilers, CMake 3.22 or newer and
Clang with libclang for bindgen. The pinned [btls fork](https://github.com/peakpassvpn/btls/tree/48dd9b96d6dd785c9bdba7a61a8710b62f506f77)
builds [BoringSSL](https://github.com/google/boringssl/blob/427ec40cc8edc545253289232e885708c409e5ea/BUILDING.md)
from source. No prebuilt Sail or BoringSSL artifact is downloaded.

- On Windows use the x64 MSVC toolchain, Visual Studio 2022 or newer with
  the Windows SDK and NASM on PATH. Set `LIBCLANG_PATH` to the LLVM bin
  directory containing `libclang.dll`. The [CI setup](../scripts/ci/setup-windows.ps1)
  checks the runner's tools and verifies the NASM 3.02 archive by SHA-256.
- On Intel macOS CI uses Xcode's Clang and libclang and sets the deployment
  target to 13.0. Linux and macOS workspace checks also need Make and GNU
  Autotools for the replication library's protobuf build.

Native CI fetches the locked graph first and runs Clippy and tests with
`--frozen`. It disables incremental compilation and debug information in
development builds to reduce disk usage.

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
The runtime image contains both sets of notices in `/usr/share/doc/waymesh/`.
The browser job exports the `console` target and passes its binary to
Playwright via `WAYMESH_BIN`.
