# Run in a fresh Windows x64 CI checkout. No elevation, installation or activation.
param([Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$RelaySha256)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Windows x64 is required'
}

function Confirm-Sha256([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "Unexpected SHA-256 for $Path"
    }
}

$target = 'x86_64-pc-windows-msvc'
$relay = Get-Item -LiteralPath 'target/relay/waymesh-relay'
Confirm-Sha256 $relay.FullName $RelaySha256
$inputDir = New-Item -ItemType Directory -Path 'target/wintun-input'
$archive = Join-Path $inputDir.FullName 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' `
    -OutFile $archive -MaximumRedirection 0 -TimeoutSec 90
Confirm-Sha256 $archive '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
Expand-Archive -LiteralPath $archive -DestinationPath $inputDir.FullName
$dll = Get-Item -LiteralPath (Join-Path $inputDir.FullName 'wintun/bin/amd64/wintun.dll')
if ($dll.Length -ne 427552) { throw 'Unexpected Wintun size' }
Confirm-Sha256 $dll.FullName 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$signature = Get-AuthenticodeSignature -LiteralPath $dll.FullName
if ($signature.Status -ne 'Valid' -or
    $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'WireGuard LLC') {
    throw 'Wintun publisher or signature validation failed'
}

$env:WAYMESH_WINTUN_PATH = $dll.FullName
$env:WAYMESH_RELAY_PATH = $relay.FullName
# Keep the C and C++ runtimes in this executable. With an explicit --target
# the flag reaches native target dependencies without affecting host tools.
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
# Frozen notice generation also resolves metadata for the full workspace.
cargo fetch --locked
cargo build --target $target --release --frozen -p vpn
# Require the source build of BoringSSL with assembly and both static libraries.
$btls = @(Get-ChildItem -Path "target/$target/release/build/btls-sys-*/output" -File)
if ($btls.Count -ne 1) { throw 'Expected one btls-sys build' }
$link = Get-Content -LiteralPath $btls[0].FullName
$cache = Get-Content -LiteralPath (Join-Path $btls[0].DirectoryName 'out/build/CMakeCache.txt')
if ($link -notcontains 'cargo:rustc-link-lib=static=ssl' -or
    $link -notcontains 'cargo:rustc-link-lib=static=crypto' -or
    !($cache -match '^CMAKE_ASM_NASM_COMPILER:[A-Z]+=.+nasm\.exe$') -or
    ($cache -match '^OPENSSL_NO_ASM:[A-Z]+=(1|YES|ON|TRUE)$')) {
    throw 'Expected static BoringSSL with NASM'
}
$package = New-Item -ItemType Directory -Path 'target/package'
$notices = New-Item -ItemType Directory -Path 'target/package/notices'
Copy-Item -LiteralPath "target/$target/release/vpn.exe" -Destination $package.FullName
Copy-Item -LiteralPath 'target/relay/notices/waymesh-relay-licenses.txt', `
    'target/relay/notices/waymesh-relay-rust.html' -Destination $notices.FullName
Copy-Item -LiteralPath (Join-Path $inputDir.FullName 'wintun/LICENSE.txt') `
    -Destination 'target/package/notices/Wintun-LICENSE.txt'
Confirm-Sha256 'target/package/notices/Wintun-LICENSE.txt' '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
python scripts/ci/notices.py vpn $target $notices.FullName

# The hosted runner already has Visual C++ runtimes, so --version alone
# would not detect a new runtime DLL dependency on a clean Windows system.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$dumpbins = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe')
if (!$dumpbins.Count) { throw 'MSVC dumpbin was not found' }

# Presence of a build input alone cannot prove it was linked into the final EXE.
@'
import os
import re
import subprocess
import sys
from pathlib import Path

exe = Path("target/package/vpn.exe")
image = exe.read_bytes()
for package in ("vpn", "waymesh-relay"):
    directory = Path("target/package/notices")
    notices = (directory / f"{package}-licenses.txt").read_text(encoding="utf-8")
    if not (directory / f"{package}-rust.html").stat().st_size:
        raise ValueError(f"{package} Rust notices missing")
    for marker in ("THIRD_PARTY_LICENSES.md", "BoringSSL/LICENSE",
                   "peakpassvpn/sail/tree/", "peakpassvpn/btls/tree/", "peakpassvpn/quinn/tree/"):
        if marker not in notices:
            raise ValueError(f"{package} notices missing {marker}")
offset = int.from_bytes(image[60:64], "little")
if image[:2] != b"MZ" or image[offset:offset+6] != b"PE\0\0\x64\x86":
    raise ValueError("Expected an AMD64 PE image")
print(f"vpn.exe: {len(image)} bytes")
output = subprocess.check_output([sys.argv[1], "/nologo", "/dependents", exe])
# Match DLL names independently of dumpbin's localized headings.
imports = {line.strip().lower() for line in output.decode("ascii", "replace").splitlines()
           if line.strip().lower().endswith(".dll")}
if "kernel32.dll" not in imports:
    raise ValueError("Could not verify the PE import table")
print("Direct imports:", ", ".join(sorted(imports)))
system = Path(os.environ["SystemRoot"]) / "System32"
external = ("msvcp", "msvcr", "vcruntime", "vccorlib", "concrt", "vcomp", "ucrtbased",
            "libgcc", "libstdc++", "libwinpthread", "libssl", "libcrypto", "wintun")
for dll in imports:
    if (not re.fullmatch(r"[a-z0-9_.+-]+\.dll", dll) or dll.startswith(external)
            or not (dll.startswith(("api-ms-win-", "ext-ms-win-")) or (system / dll).is_file())):
        raise ValueError(f"Unexpected direct DLL dependency: {dll}")
for name in ("WAYMESH_WINTUN_PATH", "WAYMESH_RELAY_PATH"):
    payload = Path(os.environ[name]).read_bytes()
    if not payload or payload not in image:
        raise ValueError(f"{name} payload missing or altered")
'@ | python - $dumpbins[0]
& './target/package/vpn.exe' --version

$checksums = Get-ChildItem -LiteralPath $package.FullName -Recurse -File |
    Sort-Object FullName | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $relative = [IO.Path]::GetRelativePath($package.FullName, $_.FullName).Replace('\', '/')
        "$hash  $relative"
    }
$checksums | Set-Content -LiteralPath 'target/package/SHA256SUMS.txt' -Encoding ascii
