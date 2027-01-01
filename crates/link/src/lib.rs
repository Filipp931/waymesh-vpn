//! One owner's Shadowsocks 2022 endpoint and the matching relay wire configuration.
#![forbid(unsafe_code)]

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use base64::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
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

const CIPHER: CipherKind = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
const KEY_LEN: usize = 32;
pub const PROBE_LEN: usize = 32;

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
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings<'a> {
    port: u16,
    key: &'a str,
}

impl Settings<'_> {
    fn validate(&self) -> Result<(), Error> {
        let mut bytes = Zeroizing::new([0; KEY_LEN]);
        if self.port < 1024
            || self.key.len() != 44
            || BASE64_STANDARD.decode_slice(self.key, &mut bytes[..]).ok() != Some(KEY_LEN)
        {
            return Err(Error::Config);
        }
        Ok(())
    }

    fn config(&self, ip: Ipv4Addr) -> Result<ServerConfig, Error> {
        self.validate()?;
        ServerConfig::new(SocketAddr::from((ip, self.port)), self.key, CIPHER)
            .map_err(|_| Error::Config)
    }
}

/// Parse the only accepted relay file format. No hostnames, plugins or cipher overrides.
pub fn relay_config(input: &[u8]) -> Result<ServerConfig, Error> {
    serde_json::from_slice::<Settings<'_>>(input)
        .map_err(|_| Error::Config)?
        .config(Ipv4Addr::UNSPECIFIED)
}

impl Endpoint {
    pub fn new(server: Ipv4Addr, port: u16, key: SecretString) -> Result<Self, Error> {
        let endpoint = Self { server, port, key };
        endpoint.settings()?;
        Ok(endpoint)
    }

    pub fn generate(server: Ipv4Addr, port: u16) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0; KEY_LEN]);
        getrandom::fill(&mut key[..]).map_err(|_| Error::Random)?;
        Self::new(server, port, BASE64_STANDARD.encode(&key[..]).into())
    }

    fn settings(&self) -> Result<Settings<'_>, Error> {
        if self.server.is_unspecified() || self.server.is_multicast() || self.server.is_broadcast()
        {
            return Err(Error::Config);
        }
        let settings = Settings {
            port: self.port,
            key: self.key.expose_secret(),
        };
        settings.validate()?;
        Ok(settings)
    }

    pub fn config_json(&self) -> Result<SecretString, Error> {
        serde_json::to_string(&self.settings()?)
            .map(Into::into)
            .map_err(|_| Error::Config)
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
            tokio::try_join!(probe_tcp(ctx.clone(), &config), probe_udp(ctx, &config))?;
            Ok(())
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

fn challenge() -> Result<[u8; PROBE_LEN], Error> {
    let mut nonce = [0; PROBE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    Ok(nonce)
}

async fn probe_tcp(ctx: SharedContext, config: &ServerConfig) -> Result<(), Error> {
    let nonce = challenge()?;
    let mut stream = ProxyClientStream::connect(ctx, config, probe_address())
        .await
        .map_err(|_| Error::Tcp)?;
    stream.write_all(&nonce).await.map_err(|_| Error::Tcp)?;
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
    fn configuration_round_trip_and_redaction() {
        let endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 12345).unwrap();
        let json = endpoint.config_json().unwrap();
        let relay = relay_config(json.expose_secret().as_bytes()).unwrap();
        let local = endpoint.server_config().unwrap();
        assert_eq!(local.key(), relay.key());
        assert_eq!(local.method(), CIPHER);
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
