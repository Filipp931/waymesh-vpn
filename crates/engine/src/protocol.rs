//! The private relay formats. Transport is the outer socket on the relay.
//! Datagram support describes the inner tunnel, including UoT.
use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize};

use crate::Error;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Vless,
    Trojan,
    Vmess,
    Hysteria2,
    Tuic,
    Anytls,
    Sail,
    Http,
    Socks,
    Wireguard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Protocol {
    pub const ALL: [Self; 10] = [
        Self::Vless,
        Self::Trojan,
        Self::Vmess,
        Self::Hysteria2,
        Self::Tuic,
        Self::Anytls,
        Self::Sail,
        Self::Http,
        Self::Socks,
        Self::Wireguard,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::Anytls => "anytls",
            Self::Sail => "sail",
            Self::Http => "http",
            Self::Socks => "socks",
            Self::Wireguard => "wireguard",
        }
    }

    pub const fn transport(self) -> Transport {
        match self {
            Self::Hysteria2 | Self::Tuic | Self::Wireguard => Transport::Udp,
            _ => Transport::Tcp,
        }
    }

    /// Only describes a generated Waymesh pair. Our HTTP endpoints use
    /// Sail's UoT v2 for datagrams. Generic CONNECT only carries streams.
    pub const fn supports_datagrams(self) -> bool {
        match self {
            Self::Vless
            | Self::Vmess
            | Self::Trojan
            | Self::Hysteria2
            | Self::Tuic
            | Self::Anytls
            | Self::Sail
            | Self::Http
            | Self::Socks
            | Self::Wireguard => true,
        }
    }

    pub(crate) fn is_vless(&self) -> bool {
        *self == Self::Vless
    }

    pub(crate) fn needs_secret(self) -> bool {
        !matches!(self, Self::Vless | Self::Vmess | Self::Wireguard)
    }
}

impl FromStr for Protocol {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == value)
            .ok_or(Error::Config)
    }
}

impl<'de> Deserialize<'de> for Protocol {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        String::deserialize(input)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.as_str())
    }
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl FromStr for Transport {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        match value {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(Error::Config),
        }
    }
}
