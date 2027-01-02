//! Credentials for one endpoint. The CA key is dropped after issuing one leaf.
//! The client receives only its trust anchor and the VLESS bearer UUID.
use std::{fmt, net::SocketAddr};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use sail::embed::{self, Config};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{Egress, Error, client_options, server_options};

const MAX_JSON: usize = 4096;
const MAX_PEM: usize = 1536;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub endpoint: SocketAddr,
    pub uuid: Uuid,
    pub server_name: String,
    pub ca_pem: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub uuid: Uuid,
    pub certificate_pem: String,
    #[serde(serialize_with = "write_key", deserialize_with = "read_key")]
    pub key_pem: SecretString,
}

fn write_key<S: Serializer>(key: &SecretString, output: S) -> Result<S::Ok, S::Error> {
    output.serialize_str(key.expose_secret())
}

fn read_key<'de, D: Deserializer<'de>>(input: D) -> Result<SecretString, D::Error> {
    String::deserialize(input).map(SecretString::from)
}

macro_rules! private_config {
    ($config:ident) => {
        impl fmt::Debug for $config {
            fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.debug_struct(stringify!($config))
                    .finish_non_exhaustive()
            }
        }

        impl $config {
            /// For the private store or an authenticated control channel only.
            pub fn config_json(&self) -> Result<SecretString, Error> {
                self.validate()?;
                let json =
                    SecretString::from(serde_json::to_string(self).map_err(|_| Error::Config)?);
                if json.expose_secret().len() > MAX_JSON {
                    return Err(Error::Config);
                }
                Ok(json)
            }

            pub fn from_json(input: &[u8]) -> Result<Self, Error> {
                // Serde also accepts positional arrays for structs. The
                // private format is a JSON object with named fields only.
                if input.len() > MAX_JSON
                    || input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
                {
                    return Err(Error::Config);
                }
                let config: Self = serde_json::from_slice(input).map_err(|_| Error::Config)?;
                config.validate()?;
                Ok(config)
            }
        }
    };
}

private_config!(ClientConfig);
private_config!(ServerConfig);

/// Issue a single endpoint identity and an independent UUIDv4 credential.
/// No DNS lookup is needed for the name used in TLS.
pub fn generate_pair(
    endpoint: SocketAddr,
    listen: SocketAddr,
) -> Result<(ClientConfig, ServerConfig), Error> {
    if endpoint.port() != listen.port() {
        return Err(Error::Config);
    }
    let server_name = format!("{}.invalid", Uuid::new_v4().simple());
    let uuid = Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "Waymesh private relay CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.not_before = now - Duration::days(1);
    ca.not_after = now + Duration::days(1826);
    let ca_key = KeyPair::generate()?;
    let ca_pem = ca.self_signed(&ca_key)?.pem();
    let mut leaf = CertificateParams::new(vec![server_name.clone()])?;
    leaf.distinguished_name
        .push(DnType::CommonName, server_name.clone());
    leaf.not_before = ca.not_before;
    leaf.not_after = ca.not_after;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate()?;
    let certificate_pem = leaf.signed_by(&key, &Issuer::new(ca, ca_key))?.pem();
    let client = ClientConfig {
        endpoint,
        uuid,
        server_name,
        ca_pem,
    };
    let server = ServerConfig {
        listen,
        uuid,
        certificate_pem,
        key_pem: key.serialize_pem().into(),
    };
    client.validate()?;
    server.validate()?;
    Ok((client, server))
}

fn one_pem(pem: &str, kind: &str) -> bool {
    pem.len() <= MAX_PEM
        && pem.starts_with(&format!("-----BEGIN {kind}-----"))
        && pem.trim_end().ends_with(&format!("-----END {kind}-----"))
        && pem.matches("-----BEGIN").count() == 1
        && pem.matches("-----END").count() == 1
}

fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn check_common(addr: SocketAddr, uuid: Uuid) -> Result<(), Error> {
    let SocketAddr::V4(v4) = addr else {
        return Err(Error::Config);
    };
    if v4.port() < 1024
        || v4.ip().is_multicast()
        || v4.ip().is_broadcast()
        || uuid.get_version() != Some(uuid::Version::Random)
        || uuid.get_variant() != uuid::Variant::RFC4122
    {
        return Err(Error::Config);
    }
    Ok(())
}

pub(crate) fn log_options() -> serde_json::Value {
    json!({ "disabled": true, "redact": ["destination", "source", "process"] })
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), Error> {
        embed::check(&self.document()?, &client_options()).map_err(|_| Error::Config)?;
        Ok(())
    }

    pub(crate) fn document(&self) -> Result<Config, Error> {
        check_common(self.endpoint, self.uuid)?;
        if self.endpoint.ip().is_unspecified()
            || !valid_name(&self.server_name)
            || !one_pem(&self.ca_pem, "CERTIFICATE")
        {
            return Err(Error::Config);
        }
        // Sail's hash-pin modes replace hostname validation. Use its
        // exclusive PEM trust store so normal chain and SAN checks both run.
        Ok(Config::Json(
            json!({
                "log": log_options(),
                "outbounds": [{
                    "type": "vless", "tag": "relay",
                    "server": self.endpoint.ip(), "server_port": self.endpoint.port(),
                    "uuid": self.uuid, "packet_encoding": "xudp",
                    "tls": { "enabled": true, "min_version": "1.3", "server_name": self.server_name,
                             "certificate": self.ca_pem }
                }],
                "route": { "final": "relay" }
            })
            .to_string(),
        ))
    }
}

impl ServerConfig {
    /// A managed VPS listener must match the wildcard IPv4 socket that
    /// the installer verifies under the systemd main PID.
    pub fn from_relay_json(input: &[u8]) -> Result<Self, Error> {
        let config = Self::from_json(input)?;
        if !config.listen.ip().is_unspecified() {
            return Err(Error::Config);
        }
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), Error> {
        let options = server_options(Egress::ProbesOnly)?;
        embed::check(&self.document()?, &options).map_err(|_| Error::Config)?;
        Ok(())
    }

    pub(crate) fn document(&self) -> Result<Config, Error> {
        check_common(self.listen, self.uuid)?;
        if !one_pem(&self.certificate_pem, "CERTIFICATE")
            || !one_pem(self.key_pem.expose_secret(), "PRIVATE KEY")
        {
            return Err(Error::Config);
        }
        // No "direct" fallback: every TCP session and UDP target goes
        // through a host outbound with explicit authorization.
        Ok(Config::Json(json!({
            "log": log_options(),
            "inbounds": [{
                "type": "vless", "tag": "in",
                "listen": self.listen.ip(), "listen_port": self.listen.port(),
                "users": [{"name": "device", "uuid": self.uuid}],
                "udp_timeout": "120s",
                "tls": { "enabled": true, "min_version": "1.3",
                         "certificate": self.certificate_pem, "key": self.key_pem.expose_secret() }
            }],
            "outbounds": [{ "type": "waymesh-egress", "tag": "gated" }],
            "route": { "final": "gated" }
        }).to_string()))
    }
}
