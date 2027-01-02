//! Public methods and private, installation-scoped relay credentials.
//! Only the client half can cross the worker boundary.
use std::{fmt, net::Ipv4Addr};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::IntoDeserializer};
use uuid::Uuid;
use waymesh_access::{Error, Result};
use waymesh_engine::{ChannelEndpoint, ClientConfig, Protocol, ServerConfig, Transport};
use waymesh_link::{Endpoint, Method as Cipher};

use super::{Identity, Role};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Shadowsocks(Cipher),
    Engine(Protocol),
}

const VLESS: &str = "vless-tls";

impl Method {
    pub const COUNT: usize = Cipher::ALL.len() + Protocol::ALL.len();

    pub fn protocol(self) -> Option<Protocol> {
        match self {
            Self::Shadowsocks(_) => None,
            Self::Engine(protocol) => Some(protocol),
        }
    }

    pub fn custom_uuid(self) -> bool {
        matches!(
            self,
            Self::Engine(Protocol::Vless | Protocol::Vmess | Protocol::Tuic)
        )
    }

    pub fn supports(self, role: Role, device: bool) -> bool {
        self.protocol()
            .is_none_or(|p| role == Role::Direct && !device && p.supports_datagrams())
    }

    #[cfg(test)]
    pub const SS: [Self; 3] = [
        Self::Shadowsocks(Cipher::Aes256Gcm),
        Self::Shadowsocks(Cipher::Aes128Gcm),
        Self::Shadowsocks(Cipher::ChaCha20Poly1305),
    ];
}

// This catalog only describes the managed pairs. In particular, HTTP and
// SOCKS datagrams require our relay's UoT support. Never derive public
// metadata by serializing a credential or accept these flags as input.
#[derive(Serialize)]
pub(super) struct Capability {
    method: Method,
    label: &'static str,
    protocol: &'static str,
    transport: &'static str,
    security: &'static str,
    authentication: &'static str,
    datagrams: &'static str,
    supports_datagrams: bool,
    device: bool,
    cascade: bool,
    custom_uuid: bool,
    experimental: bool,
    auto: bool,
}

pub(super) fn catalog() -> Vec<Capability> {
    Cipher::ALL
        .into_iter()
        .map(Method::Shadowsocks)
        .chain(Protocol::ALL.into_iter().map(Method::Engine))
        .map(|method| {
            use Method::{Engine, Shadowsocks};
            use Protocol::*;
            let (label, authentication, datagrams) = match method {
                Shadowsocks(cipher) => {
                    let label = match cipher {
                        Cipher::Aes256Gcm => "AES-256-GCM",
                        Cipher::Aes128Gcm => "AES-128-GCM",
                        Cipher::ChaCha20Poly1305 => "ChaCha20-Poly1305",
                    };
                    (label, "PSK", "UDP")
                }
                Engine(Vless) => ("VLESS TLS", "UUIDv4", "XUDP"),
                Engine(Trojan) => ("Trojan", "Password", "Trojan datagrams"),
                Engine(Vmess) => ("VMess", "UUIDv4 (AEAD)", "XUDP"),
                Engine(Hysteria2) => ("Hysteria 2", "Password", "QUIC datagrams"),
                Engine(Tuic) => ("TUIC", "UUIDv4 + password", "TUIC datagrams"),
                Engine(Anytls) => ("AnyTLS", "Password", "UoT v2"),
                Engine(Sail) => ("Sail/1", "Token", "Sail/1 datagram streams"),
                Engine(Http) => ("HTTP CONNECT", "Username + password", "UoT v2"),
                Engine(Socks) => ("SOCKS5", "Username + password", "UoT v2"),
                Engine(Wireguard) => ("WireGuard", "Peer keys", "IP packets"),
            };
            let protocol = method.protocol();
            Capability {
                method,
                label,
                authentication,
                datagrams,
                protocol: protocol.map_or("shadowsocks", Protocol::as_str),
                transport: protocol.map_or("tcp+udp", |p| p.transport().as_str()),
                security: match protocol {
                    None => "Shadowsocks 2022",
                    Some(Wireguard) => "WireGuard",
                    Some(p) if p.transport() == Transport::Udp => "QUIC / TLS 1.3",
                    Some(_) => "TLS 1.3",
                },
                supports_datagrams: protocol.is_none_or(Protocol::supports_datagrams),
                device: method.supports(Role::Direct, true),
                cascade: protocol.is_none(),
                custom_uuid: method.custom_uuid(),
                experimental: protocol == Some(Sail),
                auto: matches!(
                    method,
                    Shadowsocks(Cipher::Aes256Gcm) | Engine(Vless | Hysteria2 | Wireguard)
                ),
            }
        })
        .collect()
}

impl Default for Method {
    fn default() -> Self {
        Self::Shadowsocks(Cipher::default())
    }
}

// Keep the exact original cipher strings, including for AEAD associated data.
impl Serialize for Method {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Shadowsocks(cipher) => cipher.serialize(serializer),
            Self::Engine(Protocol::Vless) => serializer.serialize_str(VLESS),
            Self::Engine(protocol) => protocol.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(input)?;
        if name == VLESS {
            return Ok(Self::Engine(Protocol::Vless));
        }
        if let Ok(protocol) = name.parse::<Protocol>() {
            // Only the original vless-tls spelling belongs in descriptors.
            if protocol == Protocol::Vless {
                return Err(serde::de::Error::custom("unsupported channel method"));
            }
            return Ok(Self::Engine(protocol));
        }
        Cipher::deserialize(name.into_deserializer()).map(Self::Shadowsocks)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pair {
    client: ClientConfig,
    server: ServerConfig,
}

pub(super) enum Relay {
    Shadowsocks(Endpoint),
    Engine(Box<Pair>),
}

impl Relay {
    pub fn generate(id: &Identity, uuid: Option<Uuid>) -> Result<Self> {
        if !id.method.supports(id.role, id.device) || uuid.is_some() && !id.method.custom_uuid() {
            return Err(Error::Invalid);
        }
        match id.method {
            Method::Shadowsocks(cipher) => {
                Endpoint::generate_with_method(id.server, id.port, cipher)
                    .map(Self::Shadowsocks)
                    .map_err(|_| Error::Crypto)
            }
            Method::Engine(protocol) => {
                let (mut client, mut server) = waymesh_engine::generate_pair_for(
                    protocol,
                    (id.server, id.port).into(),
                    (Ipv4Addr::UNSPECIFIED, id.port).into(),
                )
                .map_err(|_| Error::Crypto)?;
                if let Some(uuid) = uuid {
                    if uuid == id.id
                        || uuid.get_version() != Some(uuid::Version::Random)
                        || uuid.get_variant() != uuid::Variant::RFC4122
                    {
                        return Err(Error::Invalid);
                    }
                    client.uuid = uuid;
                    server.uuid = uuid;
                }
                Ok(Self::Engine(Box::new(Pair { client, server })))
            }
        }
    }

    // Shadowsocks ciphertext still contains the original bare key. For
    // engine methods the entire pair is authenticated with the descriptor.
    pub fn decode(id: &Identity, secret: SecretString) -> Result<Self> {
        if !id.method.supports(id.role, id.device) {
            return Err(Error::Invalid);
        }
        match id.method {
            Method::Shadowsocks(cipher) => {
                Endpoint::with_method(id.server, id.port, secret, cipher)
                    .map(Self::Shadowsocks)
                    .map_err(|_| Error::Crypto)
            }
            Method::Engine(protocol) => {
                let pair: Pair =
                    serde_json::from_str(secret.expose_secret()).map_err(|_| Error::Crypto)?;
                if pair.client.protocol != protocol
                    || pair.server.protocol != protocol
                    || pair.client.uuid != pair.server.uuid
                    || pair.client.uuid == id.id
                    || pair.client.endpoint != (id.server, id.port).into()
                    || pair.server.listen != (Ipv4Addr::UNSPECIFIED, id.port).into()
                {
                    return Err(Error::Crypto);
                }
                pair.client.validate().map_err(|_| Error::Crypto)?;
                pair.server.validate().map_err(|_| Error::Crypto)?;
                Ok(Self::Engine(Box::new(pair)))
            }
        }
    }

    pub fn encode(&self) -> Result<SecretString> {
        match self {
            Self::Shadowsocks(ss) => Ok(ss.key.clone()),
            Self::Engine(pair) => serde_json::to_string(pair)
                .map(SecretString::from)
                .map_err(|_| Error::Crypto),
        }
    }

    pub fn move_port(mut self, port: u16) -> Self {
        match &mut self {
            Self::Shadowsocks(ss) => ss.port = port,
            Self::Engine(pair) => {
                pair.client.endpoint.set_port(port);
                pair.server.listen.set_port(port);
            }
        }
        self
    }

    pub fn client(self) -> ChannelEndpoint {
        match self {
            Self::Shadowsocks(ss) => ss.into(),
            Self::Engine(pair) => pair.client.into(),
        }
    }

    pub fn config(&self, role: Role, upstream: Option<&Self>) -> Result<SecretString> {
        match (self, role, upstream) {
            (Self::Shadowsocks(ss), Role::Direct, None) => ss.config_json(),
            (
                Self::Shadowsocks(ss),
                Role::Exit {
                    source,
                    entry_id: None,
                },
                None,
            ) => ss.exit_config_json(source),
            (Self::Shadowsocks(ss), Role::Entry { .. }, Some(Self::Shadowsocks(exit))) => {
                ss.entry_config_json(exit)
            }
            (Self::Engine(pair), Role::Direct, None) => {
                return pair.server.config_json().map_err(|_| Error::Invalid);
            }
            _ => return Err(Error::Invalid),
        }
        .map_err(|_| Error::Invalid)
    }

    #[cfg(test)]
    pub fn ss(&self) -> &Endpoint {
        let Self::Shadowsocks(endpoint) = self else {
            panic!("expected Shadowsocks")
        };
        endpoint
    }
}

// Only sanitized, transport-specific errors may reach a saved status or UI.
pub(super) enum ProbeError {
    Shadowsocks(waymesh_link::Error),
    Engine(Protocol),
}

impl From<waymesh_link::Error> for ProbeError {
    fn from(error: waymesh_link::Error) -> Self {
        Self::Shadowsocks(error)
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shadowsocks(error) => error.fmt(out),
            Self::Engine(protocol) => {
                write!(out, "authenticated {protocol} TCP or UDP probe failed")
            }
        }
    }
}

impl ProbeError {
    pub fn retry(&self) -> bool {
        use waymesh_link::Error::{Tcp, Timeout, Udp};
        matches!(
            self,
            Self::Engine(_) | Self::Shadowsocks(Tcp | Timeout | Udp)
        )
    }

    pub fn inbound(&self) -> &'static str {
        match self {
            Self::Shadowsocks(_) => "TCP and UDP",
            Self::Engine(protocol) => match protocol.transport() {
                Transport::Tcp => "TCP",
                Transport::Udp => "UDP",
            },
        }
    }
}
