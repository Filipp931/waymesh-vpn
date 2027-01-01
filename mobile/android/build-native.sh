#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the installed Linux NDK}"
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../core/target}"
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android33-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$bin/x86_64-linux-android33-clang"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export CC_x86_64_linux_android="$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$bin/llvm-ar"
export AR_x86_64_linux_android="$bin/llvm-ar"

for target in aarch64-linux-android x86_64-linux-android; do
    abi=arm64-v8a
    if [[ $target == x86_64-linux-android ]]; then abi=x86_64; fi
    cargo build --manifest-path ../core/Cargo.toml --release --locked --target "$target"
    dest="build/jniLibs/$abi"
    mkdir -p "$dest"
    "$bin/llvm-strip" --strip-unneeded -o "$dest/libwaymesh_mobile.so" \
        "$CARGO_TARGET_DIR/$target/release/libwaymesh_mobile.so"
    symbols="$("$bin/llvm-nm" -D --defined-only "$dest/libwaymesh_mobile.so")"
    for method in start stop status; do
        grep -q " Java_com_waymesh_vpn_NativeBridge_${method}$" <<< "$symbols"
    done
done
