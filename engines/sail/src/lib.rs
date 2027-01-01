//! One policy decision, one outbound chain, one TCP connection.
//!
//! The caller authenticates the device and supplies its group, current policy,
//! health, trusted prior binding and channel keys. Do not pass an untrusted
//! request directly. The adapter only generates its own engine configuration.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sail::embed::{self, Address, Config, DialStream, Instance, Options, RunDir};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use waymesh_policy::{Binding, Decision, Request};
use zeroize::Zeroizing;

const METHOD: &str = "2022-blake3-aes-256-gcm";

/// A single-user Shadowsocks 2022 endpoint. The key is standard padded
/// base64 of 32 random bytes, provisioned outside this adapter.
pub struct Endpoint {
    pub id: u32,
    pub tag: String,
    pub node: String,
    pub server: SocketAddr,
    pub key: SecretString,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The caller must obtain this snapshot from a trusted source.
#[derive(Debug)]
pub struct Credentials {
    pub revision: u32,
    pub group: String,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("route denied by policy ({0})")]
    Denied(waymesh_policy::Error),
    #[error("credential scope does not match the policy revision and group")]
    Scope,
    #[error("missing, ambiguous or invalid credentials for channel {0}")]
    Credentials(u32),
    #[error("invalid destination address")]
    Destination,
    #[error("could not encode outbound configuration")]
    Encoding,
    #[error("embedded engine failed ({0:?})")]
    Engine(embed::ErrorKind),
}

impl From<embed::Error> for Error {
    fn from(error: embed::Error) -> Self {
        // Engine diagnostic text may contain sensitive configuration.
        Self::Engine(error.kind())
    }
}

/// A selected route. Only a successful policy evaluation can construct one.
#[derive(Debug)]
pub struct Plan<'a> {
    binding: Binding,
    hops: Vec<&'a Endpoint>,
}

fn valid_key(key: &SecretString) -> bool {
    let mut decoded = Zeroizing::new([0_u8; 32]);
    let key = key.expose_secret();
    key.len() == 44 && STANDARD.decode_slice(key, &mut decoded[..]) == Ok(32) && *decoded != [0; 32]
}

fn valid_address(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        && !matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0)
}

/// Evaluate policy before looking up keys. A missing exit never promotes its
/// relay to an exit. Unselected channels never enter the engine configuration.
pub fn compile<'a>(request: &Request, credentials: &'a Credentials) -> Result<Plan<'a>, Error> {
    let (binding, evidence) = match request.resolve() {
        Decision::Denied { reason } => return Err(Error::Denied(reason)),
        Decision::Routed {
            binding, evidence, ..
        } => (binding, evidence),
    };
    if credentials.revision != binding.revision || credentials.group != binding.group {
        return Err(Error::Scope);
    }
    let mut servers = BTreeSet::new();
    let mut hops = Vec::with_capacity(evidence.len());
    for stage in evidence {
        let id = stage.health.id;
        let mut matches = credentials.endpoints.iter().filter(|e| e.id == id);
        let endpoint = matches.next().ok_or(Error::Credentials(id))?;
        if matches.next().is_some()
            || endpoint.node != stage.node
            || endpoint.tag != stage.tag
            || !valid_address(endpoint.server)
            || !servers.insert((endpoint.server.ip().to_canonical(), endpoint.server.port()))
            || !valid_key(&endpoint.key)
        {
            return Err(Error::Credentials(id));
        }
        hops.push(endpoint);
    }
    Ok(Plan { binding, hops })
}

// Borrow the keys until the one serialization into Sail's owned JSON string.
// No Debug or public configuration export on these wire types.
#[derive(Serialize)]
struct Outbound<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    tag: &'a str,
    server: IpAddr,
    server_port: u16,
    method: &'static str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detour: Option<&'a str>,
}

#[derive(Serialize)]
struct Document<'a> {
    log: serde_json::Value,
    outbounds: Vec<Outbound<'a>>,
    route: serde_json::Value,
}

impl Plan<'_> {
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    fn exit(&self) -> &str {
        &self.hops.last().expect("policy requires a stage").tag
    }

    fn config(&self) -> Result<Config, Error> {
        let mut outbounds = Vec::with_capacity(self.hops.len());
        let mut detour = None;
        for hop in &self.hops {
            outbounds.push(Outbound {
                kind: "shadowsocks",
                tag: &hop.tag,
                server: hop.server.ip(),
                server_port: hop.server.port(),
                method: METHOD,
                password: hop.key.expose_secret(),
                detour,
            });
            detour = Some(&hop.tag);
        }
        serde_json::to_string(&Document {
            log: serde_json::json!({ "disabled": true, "redact": ["destination", "source", "process"] }),
            outbounds,
            route: serde_json::json!({ "final": self.exit() }),
        })
        .map(Config::Json)
        .map_err(|_| Error::Encoding)
    }

    /// Start an isolated instance with no listeners. Only the exit can be
    /// dialled through this API. The timeout covers the dial, excluding engine
    /// start, stop and application I/O. A successful dial does not prove that
    /// the remote peer accepted the key. Check the application response.
    pub async fn dial_tcp(
        self,
        target: SocketAddr,
        timeout: Duration,
    ) -> Result<Connection, Error> {
        if !valid_address(target) {
            return Err(Error::Destination);
        }
        let config = self.config()?;
        let instance = Instance::new(options())?;
        let dial = async {
            instance.start(config).await?;
            instance
                .dial_tcp(self.exit(), Address::from(target), timeout)
                .await
        };
        match dial.await {
            Ok(stream) => Ok(Connection {
                stream,
                instance,
                binding: self.binding,
            }),
            Err(error) => {
                instance.stop().await?;
                Err(error.into())
            }
        }
    }
}

fn options() -> Options {
    Options::new().run_dir(RunDir::Off).log_lines(0)
}

/// Owns the engine driving this stream. Await close for deterministic teardown.
#[must_use]
pub struct Connection {
    stream: DialStream,
    instance: Instance,
    binding: Binding,
}

impl Connection {
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    pub fn stream(&mut self) -> &mut DialStream {
        &mut self.stream
    }

    pub async fn close(self) -> Result<(), Error> {
        drop(self.stream);
        self.instance.stop().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
