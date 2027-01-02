//! One immutable channel selected by the owner. Never accept caller-supplied
//! Sail documents, routes, or fallback outbounds.
use crate::{Client, ClientConfig, Config, Error, client_options, start};
use secrecy::ExposeSecret;
use std::{fmt, net::SocketAddr, time::Duration};
use waymesh_link::Endpoint;

#[derive(Clone)]
pub enum ChannelEndpoint {
    Shadowsocks(Endpoint),
    /// Legacy variant name for any managed Sail TLS credential.
    Vless(ClientConfig),
}

impl fmt::Debug for ChannelEndpoint {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct(match self {
            Self::Shadowsocks(_) => "Shadowsocks",
            Self::Vless(config) => config.protocol.as_str(),
        })
        .finish_non_exhaustive()
    }
}

impl From<Endpoint> for ChannelEndpoint {
    fn from(value: Endpoint) -> Self {
        Self::Shadowsocks(value)
    }
}

impl From<ClientConfig> for ChannelEndpoint {
    fn from(value: ClientConfig) -> Self {
        Self::Vless(value)
    }
}

impl ChannelEndpoint {
    pub fn supports_datagrams(&self) -> bool {
        match self {
            Self::Shadowsocks(_) => true,
            Self::Vless(config) => config.protocol.supports_datagrams(),
        }
    }

    pub fn address(&self) -> SocketAddr {
        match self {
            Self::Shadowsocks(ss) => SocketAddr::from((ss.server, ss.port)),
            Self::Vless(vless) => vless.endpoint,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Shadowsocks(ss) => ss.validate().map_err(|_| Error::Config),
            Self::Vless(vless) => vless.validate(),
        }
    }

    pub async fn probe(&self) -> Result<(), Error> {
        match self {
            Self::Shadowsocks(ss) => ss.probe().await.map_err(|_| Error::Probe),
            Self::Vless(vless) => vless.probe().await,
        }
    }

    pub async fn measure_probe(&self) -> Result<(Option<Duration>, Option<Duration>), Error> {
        match self {
            Self::Shadowsocks(ss) => ss.measure_probe().await.map_err(|_| Error::Probe),
            Self::Vless(vless) => vless.measure_probe().await,
        }
    }

    /// One packet stack with one fixed outbound. Mixed pools use Sail for
    /// both protocols so switching never needs to recreate the OS adapter.
    pub async fn start(&self) -> Result<Client, Error> {
        let ss = match self {
            Self::Shadowsocks(ss) => ss,
            Self::Vless(vless) => return vless.start().await,
        };
        ss.validate().map_err(|_| Error::Config)?;
        let document = serde_json::json!({
            "log": crate::config::log_options(),
            "outbounds": [{
                "type": "shadowsocks", "tag": "relay",
                "server": ss.server, "server_port": ss.port,
                "method": ss.method, "password": ss.key.expose_secret()
            }],
            "route": { "final": "relay" }
        });
        start(client_options(), Config::Json(document.to_string()))
            .await
            .map(Client)
    }
}
