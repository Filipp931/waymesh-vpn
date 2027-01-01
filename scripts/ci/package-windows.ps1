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
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
# Frozen notice generation also resolves metadata for the full workspace.
cargo fetch --locked
cargo build --target $target --release --frozen -p vpn
$package = New-Item -ItemType Directory -Path 'target/package'
$notices = New-Item -ItemType Directory -Path 'target/package/notices'
Copy-Item -LiteralPath "target/$target/release/vpn.exe" -Destination $package.FullName
Copy-Item -LiteralPath 'target/relay/notices/waymesh-relay-licenses.txt', `
    'target/relay/notices/waymesh-relay-rust.html' -Destination $notices.FullName
Copy-Item -LiteralPath (Join-Path $inputDir.FullName 'wintun/LICENSE.txt') `
    -Destination 'target/package/notices/Wintun-LICENSE.txt'
Confirm-Sha256 'target/package/notices/Wintun-LICENSE.txt' '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
python scripts/ci/notices.py vpn $target $notices.FullName

# Presence of a build input alone cannot prove it was linked into the final EXE.
@"
import os
from pathlib import Path

image = Path("target/package/vpn.exe").read_bytes()
offset = int.from_bytes(image[60:64], "little")
if image[:2] != b"MZ" or image[offset:offset+6] != b"PE\0\0\x64\x86":
    raise ValueError("Expected an AMD64 PE image")
for name in ("WAYMESH_WINTUN_PATH", "WAYMESH_RELAY_PATH"):
    payload = Path(os.environ[name]).read_bytes()
    if not payload or payload not in image:
        raise ValueError(f"{name} payload missing or altered")
"@ | python -
& './target/package/vpn.exe' --version

$checksums = Get-ChildItem -LiteralPath $package.FullName -Recurse -File |
    Sort-Object FullName | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $relative = [IO.Path]::GetRelativePath($package.FullName, $_.FullName).Replace('\', '/')
        "$hash  $relative"
    }
$checksums | Set-Content -LiteralPath 'target/package/SHA256SUMS.txt' -Encoding ascii
