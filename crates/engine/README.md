# Embedded Sail runtime

[Waymesh](../../README.md) links the pinned Sail library directly. Its
[workspace manifest](../../Cargo.toml) enables `all-endpoints` and carries
all four upstream patches for BoringSSL and QUIC. The smaller
[Sail experiment](../../engines/sail/README.md) remains an independent workspace.

`compiled_features()` calls the engine's own feature inventory. This is a
build diagnostic. The private configuration implemented here is VLESS over
TCP with TLS 1.3 and XUDP. Other compiled protocols do not automatically
gain a Waymesh profile, installer, server or interoperability guarantee.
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
| `ClientConfig::from_json(&[u8])`, `ServerConfig::from_json(&[u8])` | Validated credential, up to 4096 bytes |
| `config.config_json()` | Compact JSON in a `SecretString` |
| `config.validate()` | `()` after a dry configuration check |
| `client_config.start().await` | `Client`, no listener |
| `server_config.start(Egress::Relay).await` | `Server` on Linux |
| `server_config.start(Egress::ProbesOnly).await` | `Server` with no network egress |
| `client_config.probe().await`, `client.probe().await` | `()` after both challenges |
| `client_config.measure_probe().await`, `client.measure_probe().await` | Independent `(Option<Duration>, Option<Duration>)` for TCP and XUDP |
| `ServerConfig::from_relay_json(&[u8])` | Validated server credential restricted to the managed IPv4 wildcard listener |
| `client.dial_tcp(target: SocketAddr, deadline: Duration).await` | `DialStream` |
| `client.dial_udp(target: SocketAddr, deadline: Duration).await` | `DialDatagram` |
| `client.attach_tun(mtu: u16, capacity: usize).await` | `TunPacketFlow` with uplink and downlink, 1–4096 packets each |
| `client.detach_tun().await` | `()` after confirmed detachment |
| `server.wait().await` | `()` after a normal stop, or an error on failure |
| `client.stop().await`, `server.stop().await` | `()` after shutdown |

Use `is_running()` for local runtime status. A successful dial does not
establish that the server accepted the UUID or reached a destination.
Always require the application response for a verification claim.

[`ChannelEndpoint`](src/channel.rs) carries a `Shadowsocks(waymesh_link::Endpoint)`
or a `Vless(ClientConfig)` credential. Use `address()` for the numeric route
pin, `validate()` for credential checks and `probe()` or `measure_probe()`
for direct checks. `start()` creates a Sail client with just the selected
outbound. A pool still requires a separate TCP and UDP check through its
actual installed adapter before declaring readiness.

## Trust and lifetime

- `generate_pair(endpoint, listen)` issues one server certificate under a new
  private CA, then drops the signing key. The server receives the leaf and its
  private key. The client receives the exact CA certificate and a unique DNS
  name in the leaf SAN. The endpoint is a numeric IPv4 address. The name
  requires no DNS lookup. The generated pair expires after 1,826 days.
- The client's exclusive trust store replaces the default certificate store.
  The TLS stack checks the chain and the server name. Sail's leaf hash and
  public key pin options replace name verification and are intentionally absent.
  VLESS authenticates the device using a separate random UUIDv4.
- Both configurations contain that private bearer credential. Use
  `config_json` and `from_json` only inside the protected store, authenticated
  host IPC or verified SSH channel. Never print raw JSON, engine errors or
  UUIDs. The upstream library keeps its own in-memory copies.
- `ServerConfig::start` binds a single authenticated TCP listener. XUDP shares
  this listener. The host outbound limits relay traffic to public off-host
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
  with two independent 32-byte challenges. It exercises TCP and XUDP without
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
credentials, protocol probes and real raw IPv4 packets through the userspace
stack. [Egress tests](src/tests.rs) use a test-only grant for one ephemeral
loopback peer. No test creates an OS adapter, changes routes or exercises a
live VPS.
