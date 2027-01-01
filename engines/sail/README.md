# Waymesh Sail adapter

This standalone Rust workspace links [Sail 0.26.5](https://github.com/peakpassvpn/sail/tree/2aa6b8adc80b75f126764710d99eb61ae703a4e9) through its [embedding API](https://github.com/peakpassvpn/sail/blob/2aa6b8adc80b75f126764710d99eb61ae703a4e9/docs/embed.md). It opens an outbound TCP stream through a selected chain of single-user Shadowsocks 2022 servers using the 2022-blake3-aes-256-gcm method. No runtime downloader, external proxy process or client listener is required.

The root application does not link this workspace. Verification covers Linux amd64 loopback. Windows packaging, TUN, per-application routing, DNS, UDP, live VPS operation and third-party interoperability remain unverified.

## Host contract

1. Authenticate the device and obtain trusted, current policy, group, health and credentials. Only restore a prior binding kept by the host. A caller-supplied binding can pin an eligible member. Neither Request nor Credentials proves device identity.
2. Call `compile(&request, &credentials)` for the connection. The policy resolver chooses every hop. The adapter checks revision and group, matches channel ID, node and tag, and requires one valid endpoint per selected channel. Supply a separate standard-base64 key encoding 32 random bytes for each hop. Use IP socket addresses. The host enforces destination access rules.
3. Consume the plan immediately with `plan.dial_tcp(target, timeout).await`. The client config contains only the chosen outbounds. Each subsequent outbound uses the previous hop as its detour. The adapter names the exit explicitly. Sail's named dial bypasses its own user routing rules. A plan does not refresh health, expiry or revocation state after compilation.
4. Use `connection.stream()` with an application deadline and verify the peer response. The dial timeout excludes engine startup, shutdown and subsequent I/O. A returned stream can precede remote key acceptance or downstream connection failure.
5. Keep `connection.binding()` with the established connection. Await `connection.close()` for deterministic teardown. Each connection owns an engine instance. This isolates the prototype and incurs per-connection runtime overhead. Capacity and pooling require separate work.

The adapter redacts endpoint details in Debug output, drops engine diagnostic text, disables instance logging and requests source, destination and process redaction. A host tracing subscriber can still see Sail events. Filter those targets in host logs. The configuration remains in memory. Sail accepts owned JSON strings, so full memory erasure of engine copies is unverified.

## Verification

Run the isolated build from the repository root with Docker for Linux containers.

```sh
docker build --platform linux/amd64 --progress plain -f engines/sail/Dockerfile.test .
```

The check uses Rust 1.96.0, CMake, Clang, libclang and NASM. Build dependencies require network access during setup. The tests use freshly generated keys, ephemeral loopback ports and events with deadlines. They do not configure a TUN or change host routes, DNS or firewall rules.

For an already provisioned, isolated build environment, run these commands from this directory after fetching the locked dependencies.

```sh
cargo fmt --check
cargo build --frozen --lib
cargo test --frozen
cargo clippy --frozen --all-targets -- -D warnings
cargo tree --frozen -e features,no-dev -i sail
```

The suite checks one-, two- and three-hop configurations, group and revision mismatches, blocked edges, forged bindings and invalid credentials. A 65,537-byte TCP echo passes through two local encrypted hops. The test verifies both inbound handshakes and the next destination seen at each hop. Separate failure cases cover a stopped entry, a stopped exit and an incorrect key. After each failure the destination listener must have no queued connection.

### Replacing a server with open TCP connections

The [handover tests](src/tests/handover.rs) use [waymesh-migration](../../crates/migration/README.md) as a development dependency. A test host supplies profile events in memory and maps two synthetic node identities to separate loopback ports and independent keys for one logical channel. Sail carries real application bytes in both directions.

1. Keep a TCP connection through A open. Try B with a wrong key. Check that the existing stream and a fresh connection both work through A.
2. Retry delivery and reject the late acknowledgement from the failed attempt. Verify B only after its own handshake observer reports success and the application echoes the probe. Open a new connection through B and exchange more bytes on the original connection through A.
3. Check that graceful retirement is blocked until the last connection through A closes. In a separate run, force retirement and stop A with that connection open. Its client observes a broken stream and must reconnect. In both runs, the existing connection through B and a fresh one keep working after A stops.

The host must authenticate node identities, deliver updates, track open connections and actually stop the retiring server. The tests exercise these decisions in one process. They do not demonstrate remote rollout, transparent TCP migration or automatic recovery in the console.

## Dependency and release review

Sail declares Apache-2.0 in its [manifest](https://github.com/peakpassvpn/sail/blob/2aa6b8adc80b75f126764710d99eb61ae703a4e9/sail/Cargo.toml). Release review must cover provenance, transitive licenses, notices and native components including the patched BoringSSL bindings. Proprietary redistribution has not been cleared. VLESS and Sail defaults remain disabled.

The normal dependency enables only outbound-shadowsocks. Test builds also enable inbound-shadowsocks and outbound-direct for the two local servers. All four upstream patches are pinned in Cargo.toml. Cargo reports unused quinn and quinn-proto patches because QUIC is disabled. A consuming workspace must carry the patches at its own root and review the combined features.
