FROM rust:1.96.0-bookworm@sha256:5e2214abe154fe26e39f64488952e5c991eeed1d6d6da7cc8381ae83927f0cfc AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY apps/ apps/
COPY crates/ crates/
RUN cargo build --release --locked -p vpn

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ENV HOME=/var/lib/waymesh
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/waymesh
COPY --from=build /src/target/release/vpn /usr/local/bin/vpn
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/vpn"]
CMD ["--help"]
