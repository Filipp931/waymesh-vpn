# Run from the repository root. This workspace has its own lockfile.
FROM rust:1.96.0-bookworm@sha256:5e2214abe154fe26e39f64488952e5c991eeed1d6d6da7cc8381ae83927f0cfc AS deps
RUN rustup component add clippy rustfmt \
    && install -d -o 10001 -g 10001 /work/mobile/core /home/check
ENV HOME=/home/check CARGO_HOME=/home/check/.cargo CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=4
USER 10001:10001
WORKDIR /work
COPY Cargo.toml ./
COPY crates/link/Cargo.toml crates/link/
COPY crates/link/src/ crates/link/src/
WORKDIR /work/mobile/core
COPY mobile/core/Cargo.toml mobile/core/Cargo.lock ./
RUN mkdir src && touch src/lib.rs && cargo fetch --locked --target x86_64-unknown-linux-gnu

FROM deps AS check
COPY mobile/core/src/ src/
RUN --network=none cargo fmt --check \
    && rustfmt --edition 2024 --check ../../crates/link/src/lib.rs \
    && cargo clippy --workspace --frozen --all-targets --all-features -- -D warnings \
    && cargo test --workspace --frozen --all-features
