//! Owner endpoints and private relay configurations for one or two hops.
#![forbid(unsafe_code)]

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use base64::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use shadowsocks::{
    ProxyClientStream, ProxySocket, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::{socks5::Address, udprelay::options::UdpSocketControlData},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use zeroize::Zeroizing;

const MAX_KEY_LEN: usize = 32;
pub const PROBE_LEN: usize = 32;

/// Exclude special-purpose IPv4 blocks, multicast and the Azure platform
/// virtual address. The relay must also check its local interfaces.
pub fn public_ipv4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 175, 48, _]
            | [198, 18..=19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [168, 63, 129, 16]
    )
}

/// Supported single-user Shadowsocks 2022 methods. Never negotiate a fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Method {
    #[default]
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Method {
    pub const ALL: [Self; 3] = [Self::Aes256Gcm, Self::Aes128Gcm, Self::ChaCha20Poly1305];

    fn cipher(self) -> CipherKind {
        match self {
            Self::Aes256Gcm => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            Self::Aes128Gcm => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            Self::ChaCha20Poly1305 => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        }
    }

    pub fn key_len(self) -> usize {
        self.cipher().key_len()
    }

    pub fn encoded_key_len(self) -> usize {
        self.key_len().div_ceil(3) * 4
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Serialize for Method {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.cipher())
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::ALL
            .into_iter()
            .find(|method| method.cipher().to_string() == name)
            .ok_or_else(|| serde::de::Error::custom("unsupported Shadowsocks 2022 method"))
    }
}

/// A protocol-local challenge handled by the relay. Never perform a DNS lookup.
pub const PROBE_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1));
fn probe_address() -> Address {
    Address::SocketAddress(PROBE_ADDR)
}

/// Static Windows route constraints shared by setup and the tunnel survey.
/// Keep these out of Endpoint so other clients can use their own routing policy.
pub mod desktop {
    use std::net::Ipv4Addr;

    pub const TUN_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 237, 1);
    pub const DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    /// Inclusive host-order ranges excluded from the public IPv4 routes.
    pub const LOCAL: [(u32, u32); 8] = [
        (0x00000000, 0x00ffffff), // this network
        (0x0a000000, 0x0affffff),
        (0x64400000, 0x647fffff), // shared address space
        (0x7f000000, 0x7fffffff),
        (0xa9fe0000, 0xa9feffff),
        (0xac100000, 0xac1fffff),
        (0xc0a80000, 0xc0a8ffff),
        (0xe0000000, u32::MAX), // multicast and reserved
    ];

    pub fn supports_server(server: Ipv4Addr) -> bool {
        let host = u32::from(server);
        server != DNS
            && super::PROBE_ADDR.ip() != server
            && host & !3 != u32::from(TUN_IP) & !3
            && !LOCAL
                .iter()
                .any(|&(first, last)| (first..=last).contains(&host))
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid relay configuration")]
    Config,
    #[error("secure randomness unavailable")]
    Random,
    #[error("authenticated TCP probe failed")]
    Tcp,
    #[error("authenticated UDP probe failed")]
    Udp,
    #[error("relay probe timed out")]
    Timeout,
}

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub server: Ipv4Addr,
    pub port: u16,
    pub key: SecretString,
    pub method: Method,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings<'a> {
    port: u16,
    key: &'a str,
    // Preserve the exact bytes hashed by the installer for the original method.
    #[serde(default, skip_serializing_if = "Method::is_default")]
    method: Method,
    #[serde(borrow, default, skip_serializing_if = "Route::is_direct")]
    route: Route<'a>,
}

// Missing route is the original format. Explicit null, unknown variants
// and a route carrying both roles must never downgrade to a direct relay.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
enum Route<'a> {
    #[default]
    #[serde(skip)]
    Direct,
    Exit {
        source: Ipv4Addr,
    },
    Entry {
        server: Ipv4Addr,
        port: u16,
        key: &'a str,
        #[serde(default, skip_serializing_if = "Method::is_default")]
        method: Method,
    },
}

impl Route<'_> {
    fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }
}

impl Settings<'_> {
    fn validate(&self) -> Result<(), Error> {
        let mut bytes = Zeroizing::new([0; MAX_KEY_LEN]);
        let len = self.method.key_len();
        if self.port < 1024
            || self.key.len() != self.method.encoded_key_len()
            || BASE64_STANDARD.decode_slice(self.key, &mut bytes[..]).ok() != Some(len)
            || bytes[..len].iter().all(|&byte| byte == 0)
        {
            return Err(Error::Config);
        }
        Ok(())
    }

    fn config(&self, ip: Ipv4Addr) -> Result<ServerConfig, Error> {
        self.validate()?;
        ServerConfig::new(
            SocketAddr::from((ip, self.port)),
            self.key,
            self.method.cipher(),
        )
        .map_err(|_| Error::Config)
    }
}

/// Contains one or two keys. Do not log or persist these library objects.
pub struct RelayPlan {
    pub listener: ServerConfig,
    pub role: RelayRole,
}

pub enum RelayRole {
    Direct,
    Entry { upstream: Box<ServerConfig> },
    Exit { source: Ipv4Addr },
}

/// Parse a complete private relay file. Only a fixed numeric peer is allowed.
pub fn relay_plan(input: &[u8]) -> Result<RelayPlan, Error> {
    // Serde also accepts positional arrays for nested structs. No valid key,
    // method, field name or IPv4 address contains a left square bracket.
    if input.contains(&b'[') {
        return Err(Error::Config);
    }
    let settings = serde_json::from_slice::<Settings<'_>>(input).map_err(|_| Error::Config)?;
    let listener = settings.config(Ipv4Addr::UNSPECIFIED)?;
    let role = match settings.route {
        Route::Direct => RelayRole::Direct,
        Route::Exit { source } if public_ipv4(source) => RelayRole::Exit { source },
        Route::Entry {
            server,
            port,
            key,
            method,
        } if public_ipv4(server) && key != settings.key => {
            let upstream = Settings {
                port,
                key,
                method,
                route: Route::Direct,
            };
            RelayRole::Entry {
                upstream: Box::new(upstream.config(server)?),
            }
        }
        _ => return Err(Error::Config),
    };
    Ok(RelayPlan { listener, role })
}

/// A direct-only caller must never discard an entry or exit restriction.
pub fn relay_config(input: &[u8]) -> Result<ServerConfig, Error> {
    let plan = relay_plan(input)?;
    match plan.role {
        RelayRole::Direct => Ok(plan.listener),
        _ => Err(Error::Config),
    }
}

impl Endpoint {
    pub fn new(server: Ipv4Addr, port: u16, key: SecretString) -> Result<Self, Error> {
        Self::with_method(server, port, key, Method::default())
    }

    pub fn with_method(
        server: Ipv4Addr,
        port: u16,
        key: SecretString,
        method: Method,
    ) -> Result<Self, Error> {
        let endpoint = Self {
            server,
            port,
            key,
            method,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn generate(server: Ipv4Addr, port: u16) -> Result<Self, Error> {
        Self::generate_with_method(server, port, Method::default())
    }

    pub fn generate_with_method(
        server: Ipv4Addr,
        port: u16,
        method: Method,
    ) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0; MAX_KEY_LEN]);
        let bytes = &mut key[..method.key_len()];
        getrandom::fill(bytes).map_err(|_| Error::Random)?;
        Self::with_method(server, port, BASE64_STANDARD.encode(bytes).into(), method)
    }

    fn settings(&self) -> Result<Settings<'_>, Error> {
        if self.server.is_unspecified() || self.server.is_multicast() || self.server.is_broadcast()
        {
            return Err(Error::Config);
        }
        let settings = Settings {
            port: self.port,
            key: self.key.expose_secret(),
            method: self.method,
            route: Route::Direct,
        };
        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&self) -> Result<(), Error> {
        self.settings().map(|_| ())
    }

    pub fn config_json(&self) -> Result<SecretString, Error> {
        self.serialize_route(Route::Direct)
    }

    fn serialize_route(&self, route: Route<'_>) -> Result<SecretString, Error> {
        let mut settings = self.settings()?;
        settings.route = route;
        serde_json::to_string(&settings)
            .map(Into::into)
            .map_err(|_| Error::Config)
    }

    /// Dedicated exit B permits only the explicitly confirmed source of A.
    pub fn exit_config_json(&self, source: Ipv4Addr) -> Result<SecretString, Error> {
        if !public_ipv4(self.server) || !public_ipv4(source) || source == self.server {
            return Err(Error::Config);
        }
        self.serialize_route(Route::Exit { source })
    }

    /// Entry A always forwards to its own exit B using a separate credential.
    pub fn entry_config_json(&self, upstream: &Endpoint) -> Result<SecretString, Error> {
        let server = upstream.server;
        let peer = upstream.settings()?;
        if !public_ipv4(self.server)
            || !public_ipv4(server)
            || server == self.server
            || peer.key == self.key.expose_secret()
        {
            return Err(Error::Config);
        }
        self.serialize_route(Route::Entry {
            server,
            port: peer.port,
            key: peer.key,
            method: peer.method,
        })
    }

    /// The returned library object contains key material. Do not log or persist it.
    pub fn server_config(&self) -> Result<ServerConfig, Error> {
        self.settings()?.config(self.server)
    }

    /// Check both encrypted data paths. No third-party service or DNS is involved.
    pub async fn probe(&self) -> Result<(), Error> {
        let config = self.server_config()?;
        let ctx = Context::new_shared(ServerType::Local);
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                probe_tcp(ctx.clone(), &config, false),
                probe_udp(ctx, &config)
            )?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Time each authenticated exchange independently. Unlike the readiness
    /// gate, the other transport continues after a failure, up to five seconds.
    pub async fn measure_probe(&self) -> Result<(Option<Duration>, Option<Duration>), Error> {
        async fn measure(probe: impl Future<Output = Result<(), Error>>) -> Option<Duration> {
            let start = Instant::now();
            timeout(Duration::from_secs(5), probe).await.ok()?.ok()?;
            Some(start.elapsed())
        }

        let config = self.server_config()?;
        let ctx = Context::new_shared(ServerType::Local);
        Ok(tokio::join!(
            measure(probe_tcp(ctx.clone(), &config, true)),
            measure(probe_udp(ctx, &config))
        ))
    }
}

fn challenge() -> Result<[u8; PROBE_LEN], Error> {
    let mut nonce = [0; PROBE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    Ok(nonce)
}

async fn probe_tcp(
    ctx: SharedContext,
    config: &ServerConfig,
    close_write: bool,
) -> Result<(), Error> {
    let nonce = challenge()?;
    let mut stream = ProxyClientStream::connect(ctx, config, probe_address())
        .await
        .map_err(|_| Error::Tcp)?;
    stream.write_all(&nonce).await.map_err(|_| Error::Tcp)?;
    if close_write {
        // The trial listener must be reusable as soon as the test ends.
        stream.shutdown().await.map_err(|_| Error::Tcp)?;
    }
    let mut received = [0; PROBE_LEN];
    stream
        .read_exact(&mut received)
        .await
        .map_err(|_| Error::Tcp)?;
    if received != nonce {
        return Err(Error::Tcp);
    }
    Ok(())
}

async fn probe_udp(ctx: SharedContext, config: &ServerConfig) -> Result<(), Error> {
    let nonce = challenge()?;
    let target = probe_address();
    let socket = ProxySocket::connect(ctx, config)
        .await
        .map_err(|_| Error::Udp)?;
    let mut control = UdpSocketControlData::default();
    control.client_session_id = getrandom::u64().map_err(|_| Error::Random)?;

    socket
        .send_with_ctrl(&target, &control, &nonce)
        .await
        .map_err(|_| Error::Udp)?;
    let mut buf = vec![0; 65536];
    let (n, from, _, reply) = socket
        .recv_with_ctrl(&mut buf)
        .await
        .map_err(|_| Error::Udp)?;
    if from != target
        || buf[..n] != nonce
        || reply.ok_or(Error::Udp)?.client_session_id != control.client_session_id
    {
        return Err(Error::Udp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedicated_exit_and_entry_round_trip_without_direct_fallback() {
        let a = Ipv4Addr::new(100, 63, 0, 1);
        let b = Ipv4Addr::new(100, 128, 0, 1);
        for method in Method::ALL {
            let entry = Endpoint::generate(a, 9001).unwrap();
            let exit = Endpoint::generate_with_method(b, 9002, method).unwrap();
            let file = exit.exit_config_json(a).unwrap();
            assert!(!file.expose_secret().contains(entry.key.expose_secret()));
            let config = file.expose_secret().as_bytes();
            assert!(relay_config(config).is_err());
            let plan = relay_plan(config).unwrap();
            assert!(matches!(plan.role, RelayRole::Exit { source } if source == a));
            let json = entry.entry_config_json(&exit).unwrap();
            let config = json.expose_secret().as_bytes();
            assert!(relay_config(config).is_err());
            let pair = relay_plan(config).unwrap();
            let RelayRole::Entry { upstream } = pair.role else {
                panic!("expected entry");
            };
            assert_eq!(upstream.addr().host(), b.to_string());
            assert_eq!(upstream.addr().port(), exit.port);
            assert_eq!(upstream.method(), method.cipher());
            assert!(upstream.key() == plan.listener.key());
            assert!(pair.listener.key() == entry.server_config().unwrap().key());
        }
    }

    #[test]
    fn reject_invalid_roles_and_peer_settings() {
        let a = Ipv4Addr::new(100, 63, 0, 1);
        let b = Ipv4Addr::new(100, 128, 0, 1);
        let entry = Endpoint::generate(a, 9001).unwrap();
        let mut exit = Endpoint::generate(b, 9002).unwrap();
        assert!(entry.entry_config_json(&entry).is_err());
        assert!(entry.exit_config_json(a).is_err());
        exit.key = entry.key.clone();
        assert!(entry.entry_config_json(&exit).is_err());
        let key = entry.key.expose_secret();
        for route in [
            "null",
            r#""direct""#,
            r#"{"exit":null}"#,
            r#"{"exit":{"source":"10.0.0.1"}}"#,
            r#"{"exit":["100.63.0.1"]}"#,
            r#"{"exit":{"source":"100.63.0.1","key":"x"}}"#,
            r#"{"exit":{"source":"100.63.0.1"},"entry":{}}"#,
            r#"{"entry":{"server":"100.63.0.1"}}"#,
            &format!(r#"{{"entry":{{"server":"{b}","port":9002,"key":"{key}"}}}}"#),
        ] {
            let json = format!(r#"{{"port":9001,"key":"{key}","route":{route}}}"#);
            assert!(relay_plan(json.as_bytes()).is_err());
        }
        exit = Endpoint::generate(b, 9002).unwrap();
        let valid = entry.entry_config_json(&exit).unwrap();
        for invalid in [
            "10.1.1.1",
            "127.0.0.1",
            "192.0.2.1",
            "168.63.129.16",
            "localhost",
            "::1",
        ] {
            assert!(
                relay_plan(
                    valid
                        .expose_secret()
                        .replace(&b.to_string(), invalid)
                        .as_bytes()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn canonical_methods_and_exact_installation_bytes() {
        for (method, name, len) in [
            (Method::Aes256Gcm, "2022-blake3-aes-256-gcm", 32),
            (Method::Aes128Gcm, "2022-blake3-aes-128-gcm", 16),
            (
                Method::ChaCha20Poly1305,
                "2022-blake3-chacha20-poly1305",
                32,
            ),
        ] {
            assert_eq!(method.key_len(), len);
            assert_eq!(serde_json::to_value(method).unwrap(), name);
            let endpoint =
                Endpoint::generate_with_method(Ipv4Addr::LOCALHOST, 65535, method).unwrap();
            let key = endpoint.key.expose_secret();
            let json = endpoint.config_json().unwrap();
            let explicit = format!(r#"{{"port":65535,"key":"{key}","method":"{name}"}}"#);
            if method == Method::Aes256Gcm {
                assert!(json.expose_secret() == format!(r#"{{"port":65535,"key":"{key}"}}"#));
            } else {
                assert!(json.expose_secret() == explicit);
            }
            for input in [json.expose_secret(), &explicit] {
                let config = relay_config(input.as_bytes()).unwrap();
                assert_eq!(config.key().len(), len);
                assert_eq!(config.method(), method.cipher());
                assert!(config.key() == endpoint.server_config().unwrap().key());
            }
            for invalid in [
                BASE64_STANDARD.encode(vec![0; len]),
                BASE64_STANDARD.encode(vec![1; len - 1]),
                BASE64_STANDARD.encode(vec![1; len + 1]),
                key.trim_end_matches('=').to_string(),
            ] {
                assert!(relay_config(explicit.replace(key, &invalid).as_bytes()).is_err());
                assert!(
                    Endpoint::with_method(endpoint.server, endpoint.port, invalid.into(), method)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn configuration_round_trip_and_redaction() {
        let endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 12345).unwrap();
        let json = endpoint.config_json().unwrap();
        let relay = relay_config(json.expose_secret().as_bytes()).unwrap();
        let local = endpoint.server_config().unwrap();
        assert!(local.key() == relay.key());
        assert_eq!(local.method(), Method::default().cipher());
        assert_eq!(local.addr().to_string(), "127.0.0.1:12345");
        assert_eq!(relay.addr().to_string(), "0.0.0.0:12345");
        assert!(relay.mode().enable_udp() && relay.mode().enable_tcp());
        assert!(!format!("{endpoint:?}").contains(endpoint.key.expose_secret()));
        assert!(!format!("{json:?}").contains(endpoint.key.expose_secret()));
    }

    #[test]
    fn config_is_strict_even_after_mutation() {
        let mut endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 12345).unwrap();
        let key = endpoint.key.expose_secret();
        assert!(relay_config(format!(r#"[1024,"{key}"]"#).as_bytes()).is_err());
        for bad in [
            key.trim_end_matches('=').to_string(),
            format!("{key}:{key}"),
            BASE64_STANDARD.encode([1; 31]),
            BASE64_STANDARD.encode([1; 33]),
            "x".repeat(44),
        ] {
            assert!(Endpoint::new(endpoint.server, endpoint.port, bad.into()).is_err());
        }
        for suffix in [
            r#","host":"localhost"}"#,
            r#","port":2048}"#,
            r#","key":"leak"}"#,
            r#","method":null}"#,
            r#","method":"aes-256-gcm"}"#,
            r#","method":"2022-blake3-aes-128-gcm"}"#,
            r#","method":{"2022-blake3-aes-256-gcm":null}}"#,
            r#","method":"2022-blake3-aes-256-gcm","method":"2022-blake3-chacha20-poly1305"}"#,
            "} null",
        ] {
            let input = format!(r#"{{"port":1024,"key":"{key}"{suffix}"#);
            assert!(relay_config(input.as_bytes()).is_err());
        }
        endpoint.port = 1023;
        assert!(endpoint.config_json().is_err());
        assert!(endpoint.server_config().is_err());
    }
}
