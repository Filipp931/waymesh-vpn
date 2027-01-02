# Owner relay

Build on Linux x86-64 with Rust 1.96 and Debian Bookworm. The Bookworm build
uses glibc 2.34 or newer, libgcc_s and libstdc++.so.6 (Debian packages
`libc6`, `libgcc-s1` and `libstdc++6`). BoringSSL is linked into the ELF.

```sh
cargo build --release --locked -p waymesh-relay
waymesh-relay --check /run/credentials/waymesh-relay.service/config.json
waymesh-relay --config /run/credentials/waymesh-relay.service/config.json
```

The same ELF accepts two private credential formats. For Shadowsocks, generate
the JSON file with [Waymesh link](../../crates/link/README.md).
Set `port` (1024–65535), `key` (standard padded base64) and optionally
`method` as listed in the link guide. Keep the file outside the checkout.
Use a dedicated unprivileged systemd user and `LoadCredential`.
The process needs IPv4 and access to
interface enumeration via netlink. Synchronize clocks on all machines.

`--check` validates the file without binding. `--config` binds TCP and UDP
on the same IPv4 wildcard port for Shadowsocks. Restrict ingress at the VPS firewall.
Rotate a compromised key and restart the affected relays to revoke it.

For direct [engine pairs](../../crates/engine/README.md) use
`generate_pair_for(protocol, endpoint, listen)` with `listen` set to `0.0.0.0` and the
same unprivileged port. Keep the client credential on the desktop. Pass only
the server's `config_json()` to the provisioner. The original VLESS file
without a protocol field remains valid. The relay checks the typed server
credential before binding.

| Private pair | Inbound socket for both challenges |
| --- | --- |
| VLESS, Trojan, VMess, AnyTLS, Sail, HTTP, SOCKS over TLS | TCP |
| Hysteria2, TUIC over QUIC | UDP |
| Userspace WireGuard | UDP |

Each pair uses a single external listener. WireGuard needs no kernel tunnel,
privileged network access or device. The permanent server uses
`Egress::Relay` and awaits engine shutdown on SIGTERM. Verify both private
challenges with `ClientConfig::probe` before using the profile.

## Temporary probe listener

The provisioner's transient service invokes `--probe-only PORT`. It reads
one direct JSON configuration line (SS up to 1024 bytes, engine up to
4096 bytes, plus LF) from SSH
stdin. The configured and requested ports must agree. It emits `ready`
after binding the required listener(s). All engine pairs use `Egress::ProbesOnly`.
Only the authenticated 32-byte readiness
challenge can receive a reply. All forwarding and routed files are refused.
EOF, another input byte or the 30-second serving limit ends the listener.
The enclosing systemd service limits the entire upload and run to 120 seconds.

## Shadowsocks relay roles

The original file without `route` runs a direct relay. A two-hop channel
uses two dedicated instances with distinct keys. Each leg uses one
[Shadowsocks 2022](https://shadowsocks.org/doc/sip022.html)
method for both transports. Omitting `method` selects `2022-blake3-aes-256-gcm`.
The two legs may use different methods.

1. Generate B's file with `exit.exit_config_json(entry.server)`. B accepts
   only A's configured public IPv4 source on both transports. Apply the same
   restriction at B's firewall. A different NAT source will fail this check.
2. Generate A's file with `entry.entry_config_json(&exit)`. A authenticates
   the desktop, then opens a separate authenticated connection to the fixed
   B endpoint. Only A needs both keys. A can see the destination and payload
   after removing the first layer of encryption. Use application TLS.
3. Give the desktop only A's endpoint. A forwards both readiness challenges
   to B. A never connects directly to the target, including during failures.
   A successful check confirms the two legs through B. Internet egress and
   system routing require separate verification.

Both transports between A and B use the private SS control address
`192.0.2.1:2`. Inside the encrypted leg, version 1 uses byte `01` for
requests and `81` for replies, followed by IPv4 and a big-endian port.
TCP exchanges the seven-byte header once before forwarding, including
for server-first protocols. UDP uses it on every datagram with a connected
socket per association. Budget seven extra bytes on this leg. The largest
accepted UDP body is 65,418 bytes, subject to path MTU. A direct relay
rejects the control address. Deploy matching versions at A and B.

## Egress and resource limits

Each relay accepts numeric IPv4 destinations only. It rejects
[special-purpose ranges](https://www.iana.org/assignments/iana-ipv4-special-registry),
multicast, the Azure platform address and local interface addresses when
opening a flow. There is no DNS lookup on the relay. The private readiness
echo at `192.0.2.1:1` terminates on the direct relay or B. Use provider egress
rules for additional internal destinations, public NAT aliases and any
address changes during active flows.

See the [engine limits](../../crates/engine/README.md) for private pairs.
The Shadowsocks process limits concurrent TCP connections and UDP sessions to 512 each.
Both the accepted TCP socket and the connection to the target use
`TCP_NODELAY`. A request or response may span several writes. Its last
chunk can otherwise wait for an acknowledgment while the application
waits for the complete message. This can increase the number of small packets.

UDP sessions keep a replay window and up to 128 distinct destinations until
120 seconds of client inactivity. A pins B's authenticated server session ID
and checks the client ID, packet window and reply source. After 120 seconds
without a valid reply, the next request replaces the outgoing association
with a new socket and client ID. The incoming replay window stays intact.
State is in memory and resets on restart.

Run `cargo test --locked -p waymesh-relay -p waymesh-link -p waymesh-engine` in Docker with
external networking disabled. Only test builds can authorize a loopback
echo fixture. The suite does not verify Internet egress or operating system
routing.
