# Fresh GitHub-hosted Windows x64 runner. No machine-wide tool installation.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest

if (!(rustc -vV | Select-String '^host: x86_64-pc-windows-msvc$')) {
    throw 'The Windows build requires the x64 MSVC Rust toolchain'
}
Get-PSDrive -Name (Get-Location).Drive.Name
cmake --version
$llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
Get-Item -LiteralPath (Join-Path $llvm 'libclang.dll')
& (Join-Path $llvm 'clang.exe') --version
"LIBCLANG_PATH=$llvm" >> $env:GITHUB_ENV

# btls-sys invokes git apply on the BoringSSL tree copied into Cargo's OUT_DIR.
git config --global core.autocrlf false
git config --global core.longpaths true
$zip = Join-Path $env:RUNNER_TEMP 'nasm-3.02-win64.zip'
Invoke-WebRequest -Uri 'https://www.nasm.us/pub/nasm/releasebuilds/3.02/win64/nasm-3.02-win64.zip' `
    -OutFile $zip -MaximumRedirection 0 -TimeoutSec 90
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne
    '161d0bfaff53c2f9e9f3e69fd0672323ebabafd1268976a5cec11be92a19aee7') {
    throw 'Unexpected NASM archive SHA-256'
}
Expand-Archive -LiteralPath $zip -DestinationPath $env:RUNNER_TEMP
$nasm = Join-Path $env:RUNNER_TEMP 'nasm-3.02'
& (Join-Path $nasm 'nasm.exe') -v
$nasm >> $env:GITHUB_PATH
