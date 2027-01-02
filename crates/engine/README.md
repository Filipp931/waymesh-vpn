# Embedded Sail runtime

[Waymesh](../../README.md) links the pinned Sail library directly. Its
[workspace manifest](../../Cargo.toml) enables `all-endpoints` and carries
all four upstream patches for BoringSSL and QUIC. The smaller
[Sail experiment](../../engines/sail/README.md) remains an independent workspace.

`compiled_features()` returns Sail's build diagnostic. Use `Protocol::ALL`
for the managed pairs. Their JSON protocol names, required listening sockets
and inner datagram paths are listed below. All carry TCP streams.

| Protocol | Outer socket | Device authentication | Inner UDP |
|---|---|---|---|
| `vless` | TCP, TLS 1.3 | UUIDv4 | XUDP |
| `trojan` | TCP, TLS 1.3 | Password | Trojan datagrams |
| `vmess` | TCP, TLS 1.3 | UUIDv4, AEAD only | XUDP |
| `hysteria2` | UDP, QUIC | Password | QUIC datagrams |
| `tuic` | UDP, QUIC | UUIDv4 and password | TUIC datagrams |
| `anytls` | TCP, TLS 1.3 | Password | UoT v2 |
| `sail` | TCP, TLS 1.3 | Sail/1 token | Sail/1 datagram streams |
| `http` | TCP, TLS 1.3 | Authenticated HTTP/1.1 CONNECT | UoT v2 |
| `socks` | TCP, TLS 1.3 | SOCKS5 username and password | UoT v2 |
| `wireguard` | UDP | WireGuard peer keys | IP packets |

Use `protocol.transport()` for the outer `Transport::Tcp` or `Transport::Udp`
and `protocol.supports_datagrams()` for the payload capability. The HTTP
and SOCKS5 pairs require the owner relay's UDP-over-TCP (UoT) support.
Ordinary HTTP CONNECT only transports TCP. The SOCKS5 pair disables UDP
ASSOCIATE. It connects through a TLS stream pinned to the managed endpoint,
with no independently selected UDP relay.

Sail/1 is experimental in this pin. Its required fallback maps only an
unnegotiated ALPN to a reserved loopback socket that never listens. The
server offers only HTTP/1.1 ALPN. Failed authentication closes the stream.
No web origin, DNS destination or external fallback is configured.

WireGuard runs entirely in Sail's userspace stack. Each instance has one
peer with its own key pair on each side. The private document holds the
local private key and the peer's public key. Addresses exist only inside
that pair. The server accepts the client's single IPv4 /32 and verifies
the peer's public key and source address again before application egress.
The client uses a UDP socket connected to the specified VPS address and
port. New sessions from the peer are rejected on the client. The host
reserves the relay's exact UDP socket before starting Sail. A dry check
reserves nothing. No WireGuard system interface or host route is created.
On an active tunnel, probe with the existing `Client`. A second client
with the same key can move the server's peer to its new UDP socket.
Use `client_config.shares_wireguard_peer(&other)` on validated credentials
to detect a repeated relay key before building a pool.
Fresh clients wait one handshake interval before start to allow sequential
checks. UDP replies must come from a requested address and port, even on
an active flow.

Shadowsocks-only tunnels, direct Shadowsocks probes and the Shadowsocks
relay use the original implementation. A [mixed tunnel](../tunnel/README.md)
also uses Sail's Shadowsocks 2022 outbound for its Shadowsocks packet path.

## Host API

Use `waymesh-engine.workspace = true` in the host manifest. The entry points
below all return `Result<_, waymesh_engine::Error>`. Credential methods only
accept the private Waymesh schema. Unknown fields and mismatched server key
pairs fail validation.

| Call | Successful result |
|---|---|
| `generate_pair(endpoint: SocketAddr, listen: SocketAddr)` | `(ClientConfig, ServerConfig)` with the same port on each side |
| `generate_pair_for(protocol: Protocol, endpoint: SocketAddr, listen: SocketAddr)` | The requested private pair. `generate_pair` defaults to VLESS |
| `ClientConfig::from_json(&[u8])`, `ServerConfig::from_json(&[u8])` | Validated credential, up to 4096 bytes |
| `config.config_json()` | Compact JSON in a `SecretString` |
| `config.validate()` | `()` after a dry configuration check |
| `client_config.start().await` | `Client`, no listener |
| `server_config.start(Egress::Relay).await` | `Server` on Linux |
| `server_config.start(Egress::ProbesOnly).await` | `Server` with no network egress |
| `client_config.probe().await`, `client.probe().await` | `()` after both challenges |
| `client_config.measure_probe().await`, `client.measure_probe().await` | Independent `(Option<Duration>, Option<Duration>)` for TCP and UDP |
| `ServerConfig::from_relay_json(&[u8])` | Validated server credential restricted to the managed IPv4 wildcard listener |
| `client.dial_tcp(target: SocketAddr, deadline: Duration).await` | `DialStream` |
| `client.dial_udp(target: SocketAddr, deadline: Duration).await` | `DialDatagram` |
| `client.attach_tun(mtu: u16, capacity: usize).await` | `TunPacketFlow` with uplink and downlink, 1–4096 packets each |
| `client.detach_tun().await` | `()` after confirmed detachment |
| `server.wait().await` | `()` after a normal stop, or an error on failure |
| `client.stop().await`, `server.stop().await` | `()` after shutdown |

Use `is_running()` for local runtime status. A successful dial does not
establish that the server authenticated the device or reached a destination.
Always require the application response for a verification claim.

[`ChannelEndpoint`](src/channel.rs) carries a `Shadowsocks(waymesh_link::Endpoint)`
or a `Vless(ClientConfig)` credential. The latter keeps its original variant
name for compatibility. Read `config.protocol` to identify the protocol.
Use `address()` for the numeric route
pin, `validate()` for credential checks and `probe()` or `measure_probe()`
for direct checks. `start()` creates a Sail client with just the selected
outbound. A pool still requires a separate TCP and UDP check through its
actual installed adapter before declaring readiness.

## Trust and lifetime

- Each TLS or QUIC pair gets one server certificate under a new
  private CA, then drops the signing key. The server receives the leaf and its
  private key. The client receives the exact CA certificate and a unique DNS
  name in the leaf SAN. The endpoint is a numeric IPv4 address. The name
  requires no DNS lookup. The generated pair expires after 1,826 days.
- The client's exclusive trust store replaces the default certificate store.
  The TLS stack checks the chain and the server name. Sail's leaf hash and
  public key pin options replace name verification and are intentionally absent.
  The device authenticates independently with the protocol's own credential.
  Passwords and tokens use 32 fresh random bytes per pair. The UUID identifies
  the pair and is used in authentication for VLESS, VMess and TUIC.
- VLESS omits the protocol and all additional fields, preserving its original
  serialized bytes. TLS credentials never contain WireGuard keys, and
  WireGuard credentials omit all TLS fields. Treat either side as private. Use
  `config_json` and `from_json` only inside the protected store, authenticated
  host IPC or verified SSH channel. Never print raw JSON, engine errors or
  UUIDs. The upstream library keeps its own in-memory copies.
- `ServerConfig::start` exposes one authenticated listener. The host outbound
  limits relay traffic to public off-host
  IPv4 addresses on Linux. It verifies the session identity and examines
  every UDP destination. Responses are accepted only from destinations sent
  to by the association. The limits are 512 sessions, 128 handshakes, 64
  handshakes per source, 10 seconds per handshake and 128 targets per UDP
  association. `Egress::ProbesOnly` allows only the in-memory challenge.
  `allows_public(SocketAddr) -> bool` exposes the same public IPv4 check.
- Rotate by generating a new pair for the new generation, staging the
  server and pin together, and requiring the new client probe before
  switching traffic. Keep the prior credential separate for rollback.
  Stop the old instance after draining or explicitly terminating old
  connections. Revoke the old credential in the host store. The engine
  does not persist generation numbers or coordinate a rollout.
- `ClientConfig::probe` tests application traffic through that private relay
  with two independent 32-byte challenges. It exercises TCP and UDP without
  contacting a third-party host. This establishes no external reachability.
- `Client::attach_tun` creates a bounded IP packet bridge. The host owns the
  adapter, route exclusions, packet pumps, DNS and firewall rules. A host
  stops the pumps, awaits `detach_tun` and calls `stop` even after a failure.
  A relay host monitors `Server::wait` and awaits `stop` on shutdown.

The generated documents have no control API, telemetry destination, download
source, proxy subscription or automatic OS network configuration. Instance
logging is disabled. A host with a global tracing subscriber should exclude
Sail targets. No helper process runs.

## Checks

From the repository root, run the [Linux workspace checks](../../docker/Dockerfile).

```sh
docker build --platform linux/amd64 --target check --output type=cacheonly -f docker/Dockerfile .
```

[Loopback tests](tests/loopback.rs) check TLS identity failures, rejected
credentials, protocol probes, legacy VLESS bytes and real raw IPv4 packets
through the userspace stack. [WireGuard tests](tests/wireguard.rs) check
peer identity in both directions and the lifetime of the bound socket.
[SOCKS tests](tests/socks.rs) cover plaintext,
missing authentication and UDP ASSOCIATE. [Egress tests](src/tests.rs)
grant one ephemeral loopback peer TCP and UDP access and check denied
destinations under both server policies. All pairs exchange UDP payloads
of 1200, 1372 and 1472 bytes on loopback. A real network can have a smaller
path MTU. No test creates an OS adapter, changes routes or exercises a live VPS.
