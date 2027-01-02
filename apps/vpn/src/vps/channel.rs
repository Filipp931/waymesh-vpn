//! Public methods and private, installation-scoped relay credentials.
//! Only the client half can cross the worker boundary.
use std::{fmt, net::Ipv4Addr};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::IntoDeserializer};
use uuid::Uuid;
use waymesh_access::{Error, Result};
use waymesh_engine::{ChannelEndpoint, ClientConfig, ServerConfig};
use waymesh_link::{Endpoint, Method as Cipher};

use super::{Identity, Role};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Shadowsocks(Cipher),
    VlessTls,
}

const VLESS: &str = "vless-tls";

impl Method {
    pub fn supports(self, role: Role, device: bool) -> bool {
        self != Self::VlessTls || (role == Role::Direct && !device)
    }

    #[cfg(test)]
    pub const SS: [Self; 3] = [
        Self::Shadowsocks(Cipher::Aes256Gcm),
        Self::Shadowsocks(Cipher::Aes128Gcm),
        Self::Shadowsocks(Cipher::ChaCha20Poly1305),
    ];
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
            Self::VlessTls => serializer.serialize_str(VLESS),
        }
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(input)?;
        if name == VLESS {
            return Ok(Self::VlessTls);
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
    Vless(Pair),
}

impl Relay {
    pub fn generate(id: &Identity, uuid: Option<Uuid>) -> Result<Self> {
        if !id.method.supports(id.role, id.device) {
            return Err(Error::Invalid);
        }
        match id.method {
            Method::Shadowsocks(cipher) if uuid.is_none() => {
                Endpoint::generate_with_method(id.server, id.port, cipher)
                    .map(Self::Shadowsocks)
                    .map_err(|_| Error::Crypto)
            }
            Method::Shadowsocks(_) => Err(Error::Invalid),
            Method::VlessTls => {
                let (mut client, mut server) = waymesh_engine::generate_pair(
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
                Ok(Self::Vless(Pair { client, server }))
            }
        }
    }

    // Shadowsocks ciphertext still contains the original bare key. For
    // VLESS the entire pair is authenticated with the same descriptor.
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
            Method::VlessTls => {
                let pair: Pair =
                    serde_json::from_str(secret.expose_secret()).map_err(|_| Error::Crypto)?;
                if pair.client.uuid != pair.server.uuid
                    || pair.client.endpoint != (id.server, id.port).into()
                    || pair.server.listen != (Ipv4Addr::UNSPECIFIED, id.port).into()
                {
                    return Err(Error::Crypto);
                }
                pair.client.validate().map_err(|_| Error::Crypto)?;
                pair.server.validate().map_err(|_| Error::Crypto)?;
                Ok(Self::Vless(pair))
            }
        }
    }

    pub fn encode(&self) -> Result<SecretString> {
        match self {
            Self::Shadowsocks(ss) => Ok(ss.key.clone()),
            Self::Vless(pair) => serde_json::to_string(pair)
                .map(SecretString::from)
                .map_err(|_| Error::Crypto),
        }
    }

    pub fn move_port(mut self, port: u16) -> Self {
        match &mut self {
            Self::Shadowsocks(ss) => ss.port = port,
            Self::Vless(pair) => {
                pair.client.endpoint.set_port(port);
                pair.server.listen.set_port(port);
            }
        }
        self
    }

    pub fn client(self) -> ChannelEndpoint {
        match self {
            Self::Shadowsocks(ss) => ss.into(),
            Self::Vless(pair) => pair.client.into(),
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
            (Self::Vless(pair), Role::Direct, None) => {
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
    Vless,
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
            Self::Vless => out.write_str("authenticated VLESS TLS TCP or XUDP probe failed"),
        }
    }
}

impl ProbeError {
    pub fn retry(&self) -> bool {
        use waymesh_link::Error::{Tcp, Timeout, Udp};
        matches!(self, Self::Vless | Self::Shadowsocks(Tcp | Timeout | Udp))
    }

    pub fn inbound(&self) -> &'static str {
        match self {
            Self::Shadowsocks(_) => "TCP and UDP",
            Self::Vless => "TCP",
        }
    }
}
