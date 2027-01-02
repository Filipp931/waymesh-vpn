FROM rust:1.96.0-bookworm@sha256:5e2214abe154fe26e39f64488952e5c991eeed1d6d6da7cc8381ae83927f0cfc AS deps
ENV HOME=/home/build CARGO_HOME=/home/build/.cargo CARGO_BUILD_JOBS=4 CMAKE_BUILD_PARALLEL_LEVEL=4
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang libclang-dev cmake nasm \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 /src /home/build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY apps/relay/Cargo.toml apps/relay/
COPY apps/vpn/Cargo.toml apps/vpn/
COPY crates/access/Cargo.toml crates/access/
COPY crates/distribution/Cargo.toml crates/distribution/
COPY crates/engine/Cargo.toml crates/engine/
COPY crates/geo/Cargo.toml crates/geo/
COPY crates/link/Cargo.toml crates/link/
COPY crates/migration/Cargo.toml crates/migration/
COPY crates/policy/Cargo.toml crates/policy/
COPY crates/provision/Cargo.toml crates/provision/
COPY crates/replication/Cargo.toml crates/replication/
COPY crates/tunnel/Cargo.toml crates/tunnel/
COPY crates/worker/Cargo.toml crates/worker/
# Let Cargo discover workspace members for dependency fetching only.
RUN for path in apps/* crates/*; do mkdir "$path/src"; done \
    && for path in apps/*; do touch "$path/src/main.rs"; done \
    && for path in crates/*; do touch "$path/src/lib.rs"; done
USER 10001:10001
RUN cargo fetch --locked --target x86_64-unknown-linux-gnu

FROM deps AS check
USER root
# OpenSSH's ssh-keygen resolves its caller by uid, including in offline tests.
RUN useradd --uid 10001 --no-user-group --no-create-home --home-dir /home/build waymesh-check
RUN rustup component add clippy rustfmt
USER 10001:10001
ENV CARGO_PROFILE_DEV_DEBUG=0
COPY apps/ apps/
COPY crates/ crates/
# Verify the unified dependency features, including any pulled in by host crates.
RUN --network=none <<'CHECK'
set -eu
cargo tree --frozen --workspace --all-features --prefix none --format '{lib} {f}' > /tmp/waymesh-deps
awk '$1 == "sail" {print $2}' /tmp/waymesh-deps | tr ',' '\n' | sort -u > /tmp/sail-features
grep -qx all-endpoints /tmp/sail-features
if grep -Ex 'default|api|clash-api|auto-reload|outbound-provider|plugin|fault-injection|internal-diagnostics' /tmp/sail-features; then
    exit 1
fi
CHECK
RUN --network=none cargo fmt --all --check \
    && cargo clippy --workspace --frozen --all-targets --all-features -- -D warnings \
    && cargo test --workspace --frozen --all-features

FROM deps AS relay-build
COPY apps/relay/ apps/relay/
COPY crates/engine/ crates/engine/
COPY crates/link/ crates/link/
RUN --network=none cargo build --frozen --release -p waymesh-relay \
    && readelf -h target/release/waymesh-relay > header \
    && grep -Eq 'Class: +ELF64$' header \
    && grep -Eq 'Type: +(EXEC|DYN) ' header \
    && grep -Eq 'Machine: +Advanced Micro Devices X86-64$' header \
    && test -x target/release/waymesh-relay

FROM relay-build AS relay-notices
COPY scripts/ci/ scripts/ci/
RUN --network=none python3 scripts/ci/notices.py waymesh-relay x86_64-unknown-linux-gnu notices

FROM scratch AS relay
COPY --from=relay-build /src/target/release/waymesh-relay /waymesh-relay
COPY --from=relay-notices /src/notices/ /notices/

FROM relay-build AS build
COPY apps/ apps/
COPY crates/ crates/
RUN --network=none WAYMESH_RELAY_PATH=/src/target/release/waymesh-relay \
    cargo build --release --frozen -p vpn

FROM scratch AS console
COPY --from=build /src/target/release/vpn /vpn

FROM build AS console-notices
COPY scripts/ci/ scripts/ci/
RUN --network=none python3 scripts/ci/notices.py vpn x86_64-unknown-linux-gnu notices

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ENV HOME=/var/lib/waymesh
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/waymesh
COPY --from=build /src/target/release/vpn /usr/local/bin/vpn
COPY --from=relay-notices /src/notices/ /usr/share/doc/waymesh/
COPY --from=console-notices /src/notices/ /usr/share/doc/waymesh/
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/vpn"]
CMD ["--help"]
