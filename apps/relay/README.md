# Owner relay

Build on Linux x86-64 with Rust 1.96 and Debian Bookworm. The Bookworm build
uses glibc 2.34 or newer and libgcc_s (Debian packages "libc6" and "libgcc-s1").

```sh
cargo build --release --locked -p waymesh-relay
waymesh-relay --check /run/credentials/waymesh-relay.service/config.json
waymesh-relay --config /run/credentials/waymesh-relay.service/config.json
```

Generate the private JSON file with [Waymesh link](../../crates/link/README.md).
Set `port` (1024–65535), `key` (standard padded base64) and optionally
`method` as listed in the link guide. Keep the file outside the checkout.
Use a dedicated unprivileged systemd user and `LoadCredential`.
The process needs IPv4 and access to
interface enumeration via netlink. Keep both machines' clocks synchronized.

`--check` validates the file without binding. `--config` binds TCP and UDP
on the same IPv4 wildcard port. Restrict ingress at the VPS firewall. Anyone
with the key can use this relay. Rotate the key and restart to revoke it.

Each relay uses one [Shadowsocks 2022](https://shadowsocks.org/doc/sip022.html)
method for both transports. Omitting `method` selects `2022-blake3-aes-256-gcm`.
It accepts numeric IPv4 destinations only.
It rejects [special-purpose ranges](https://www.iana.org/assignments/iana-ipv4-special-registry),
multicast, the Azure platform address and local interface addresses when
opening a flow. There is no DNS lookup on the relay. The private readiness
echo at `192.0.2.1:1` never creates an outbound socket. Use provider egress
rules for additional internal destinations, public NAT aliases and any
address changes during active flows.

The process limits concurrent TCP connections and UDP sessions to 512 each.
Both the accepted TCP socket and the connection to the target use
`TCP_NODELAY`. A request or response may span several writes. Its last
chunk can otherwise wait for an acknowledgment while the application
waits for the complete message. This can increase the number of small packets.

UDP sessions keep a replay window and up to 128 distinct destinations until
120 seconds of client inactivity. State is in memory and resets on restart.

Run `cargo test --locked -p waymesh-relay -p waymesh-link` in Docker with
external networking disabled. Only test builds can authorize a loopback
echo fixture. The suite does not verify Internet egress or operating system
routing.
