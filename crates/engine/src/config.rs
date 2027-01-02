//! Credentials for one endpoint. The CA key is dropped after issuing one leaf.
//! The client receives its trust anchor and one device credential.
use std::{fmt, net::SocketAddr, sync::Arc};

use base64::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use sail::embed::{self, Config, Options};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Egress, Error, Protocol, client_options, server_options};

const MAX_JSON: usize = 4096;
const MAX_PEM: usize = 1536;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub endpoint: SocketAddr,
    pub uuid: Uuid,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "nonempty"
    )]
    pub server_name: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "nonempty"
    )]
    pub ca_pem: String,
    #[serde(default, skip_serializing_if = "Protocol::is_vless")]
    pub protocol: Protocol,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_auth"
    )]
    auth: Option<Auth>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::wireguard::read_keys"
    )]
    pub(crate) wireguard: Option<crate::wireguard::Keys>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub uuid: Uuid,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "nonempty"
    )]
    pub certificate_pem: String,
    #[serde(
        default = "empty_key",
        skip_serializing_if = "missing_key",
        serialize_with = "write_key",
        deserialize_with = "read_key"
    )]
    pub key_pem: SecretString,
    #[serde(default, skip_serializing_if = "Protocol::is_vless")]
    pub protocol: Protocol,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_auth"
    )]
    auth: Option<Auth>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::wireguard::read_keys"
    )]
    pub(crate) wireguard: Option<crate::wireguard::Keys>,
}

#[derive(Clone, Serialize)]
#[serde(transparent)]
struct Auth(#[serde(serialize_with = "write_key")] SecretString);

// Absence, but never JSON null, is valid for a UUID-only protocol.
fn read_auth<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Auth>, D::Error> {
    read_key(input).map(Auth).map(Some)
}

fn credential(protocol: Protocol, auth: Option<&Auth>) -> Result<&str, Error> {
    match (protocol.needs_secret(), auth) {
        (false, None) => Ok(""),
        (true, Some(auth)) => {
            let secret = auth.0.expose_secret();
            if secret.len() != 43 {
                return Err(Error::Config);
            }
            let bytes = Zeroizing::new(
                BASE64_URL_SAFE_NO_PAD
                    .decode(secret)
                    .map_err(|_| Error::Config)?,
            );
            if bytes.len() != 32 || bytes.iter().all(|b| *b == 0) {
                return Err(Error::Config);
            }
            Ok(secret)
        }
        _ => Err(Error::Config),
    }
}

fn empty_key() -> SecretString {
    String::new().into()
}

fn missing_key(key: &SecretString) -> bool {
    key.expose_secret().is_empty()
}

fn nonempty<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let value = String::deserialize(input)?;
    if value.is_empty() {
        return Err(serde::de::Error::custom("empty credential field"));
    }
    Ok(value)
}

fn write_key<S: Serializer>(key: &SecretString, output: S) -> Result<S::Ok, S::Error> {
    output.serialize_str(key.expose_secret())
}

fn read_key<'de, D: Deserializer<'de>>(input: D) -> Result<SecretString, D::Error> {
    nonempty(input).map(SecretString::from)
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
    generate_pair_for(Protocol::Vless, endpoint, listen)
}

/// Issue one private device credential. The UUID identifies the pair
/// even for protocols that authenticate with a password or public keys.
pub fn generate_pair_for(
    protocol: Protocol,
    endpoint: SocketAddr,
    listen: SocketAddr,
) -> Result<(ClientConfig, ServerConfig), Error> {
    if endpoint.port() != listen.port() {
        return Err(Error::Config);
    }
    let uuid = Uuid::new_v4();
    if protocol == Protocol::Wireguard {
        let (client_keys, server_keys) = crate::wireguard::pair();
        let client = ClientConfig {
            endpoint,
            uuid,
            server_name: String::new(),
            ca_pem: String::new(),
            protocol,
            auth: None,
            wireguard: Some(client_keys),
        };
        let server = ServerConfig {
            listen,
            uuid,
            certificate_pem: String::new(),
            key_pem: empty_key(),
            protocol,
            auth: None,
            wireguard: Some(server_keys),
        };
        client.validate()?;
        server.validate()?;
        return Ok((client, server));
    }
    let auth = if protocol.needs_secret() {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| Error::Credentials)?;
        Some(Auth(BASE64_URL_SAFE_NO_PAD.encode(*bytes).into()))
    } else {
        None
    };
    let server_name = format!("{}.invalid", Uuid::new_v4().simple());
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
        protocol,
        auth: auth.clone(),
        wireguard: None,
    };
    let server = ServerConfig {
        listen,
        uuid,
        certificate_pem,
        key_pem: key.serialize_pem().into(),
        protocol,
        auth,
        wireguard: None,
    };
    client.validate()?;
    server.validate()?;
    Ok((client, server))
}

// Never pass a path, extra block, non-base64 text or appended DER to Sail.
fn one_pem(pem: &str, kind: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if pem.len() > MAX_PEM {
        return Err(Error::Config);
    }
    let mut lines = pem.lines();
    if lines.next() != Some(format!("-----BEGIN {kind}-----").as_str())
        || lines.next_back() != Some(format!("-----END {kind}-----").as_str())
    {
        return Err(Error::Config);
    }
    let mut body = Zeroizing::new(String::new());
    for line in lines {
        if line.is_empty() || line.len() > 64 {
            return Err(Error::Config);
        }
        body.push_str(line);
    }
    if body.is_empty() {
        return Err(Error::Config);
    }
    BASE64_STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| Error::Config)
}

fn certificate(pem: &str, ca: bool) -> Result<(), Error> {
    let der = one_pem(pem, "CERTIFICATE")?;
    let (tail, cert) = x509_parser::parse_x509_certificate(&der).map_err(|_| Error::Config)?;
    if !tail.is_empty() || cert.is_ca() != ca || !cert.validity().is_valid() {
        return Err(Error::Config);
    }
    if ca && (cert.subject() != cert.issuer() || cert.verify_signature(None).is_err()) {
        return Err(Error::Config);
    }
    Ok(())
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
        check(self.settings()?)
    }

    pub(crate) fn settings(&self) -> Result<(Options, Config), Error> {
        check_common(self.endpoint, self.uuid)?;
        if self.endpoint.ip().is_unspecified() {
            return Err(Error::Config);
        }
        let secret = credential(self.protocol, self.auth.as_ref())?;
        if self.protocol == Protocol::Wireguard {
            return crate::wireguard::client(self);
        }
        if self.wireguard.is_some() || !valid_name(&self.server_name) {
            return Err(Error::Config);
        }
        certificate(&self.ca_pem, true)?;
        let (options, outbounds) = self.outbounds(client_options(), secret)?;
        let document = json!({
            "log": log_options(),
            "outbounds": outbounds,
            "route": { "final": "relay" }
        });
        Ok((options, Config::Json(document.to_string())))
    }

    fn outbounds(&self, options: Options, secret: &str) -> Result<(Options, Vec<Value>), Error> {
        // Sail's hash-pin modes replace hostname validation. Use its
        // exclusive PEM trust store so normal chain and SAN checks both run.
        let mut out = json!({
            "type": self.protocol, "tag": "relay",
            "server": self.endpoint.ip(), "server_port": self.endpoint.port(),
            "tls": { "enabled": true, "min_version": "1.3", "server_name": self.server_name,
                     "certificate": self.ca_pem }
        });
        if self.protocol.transport() == crate::Transport::Tcp {
            out["tls"]["utls"] = json!({"enabled": false});
        }
        match self.protocol {
            Protocol::Wireguard => return Err(Error::Config),
            Protocol::Socks => return crate::socks::client(options, self, secret),
            Protocol::Vless | Protocol::Vmess => {
                out["uuid"] = json!(self.uuid);
                out["packet_encoding"] = json!("xudp");
                if self.protocol == Protocol::Vmess {
                    out["security"] = json!("auto");
                    out["alter_id"] = json!(0);
                }
            }
            Protocol::Trojan | Protocol::Hysteria2 | Protocol::Anytls => {
                out["password"] = json!(secret);
            }
            Protocol::Tuic => {
                out["uuid"] = json!(self.uuid);
                out["password"] = json!(secret);
            }
            Protocol::Sail => {
                out["token"] = json!(secret);
                out["tls"]["alpn"] = json!(["http/1.1"]);
            }
            Protocol::Http => {
                out["tag"] = json!("https");
                out["username"] = json!("device");
                out["password"] = json!(secret);
                out["version"] = json!(1);
                let options = options
                    .outbound_kind("waymesh-connect", |_| Ok(Arc::new(crate::http::Connect)))?;
                let relay = json!({"tag": "relay", "type": "waymesh-connect"});
                return Ok((options, vec![relay, out]));
            }
        }
        Ok((options, vec![out]))
    }
}

fn check((options, document): (Options, Config)) -> Result<(), Error> {
    let warnings = embed::check(&document, &options).map_err(|_| Error::Config)?;
    if !warnings.is_empty() {
        return Err(Error::Config);
    }
    Ok(())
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
        // A dry check opens no sockets. Runtime supplies a reserved port.
        check(self.settings(Egress::ProbesOnly, Some(1))?)
    }

    pub(crate) fn settings(
        &self,
        policy: Egress,
        reject_port: Option<u16>,
    ) -> Result<(Options, Config), Error> {
        check_common(self.listen, self.uuid)?;
        let secret = credential(self.protocol, self.auth.as_ref())?;
        if self.protocol == Protocol::Wireguard {
            return crate::wireguard::server(self, policy, None);
        }
        if self.wireguard.is_some() {
            return Err(Error::Config);
        }
        certificate(&self.certificate_pem, false)?;
        let key = one_pem(self.key_pem.expose_secret(), "PRIVATE KEY")?;
        KeyPair::try_from(key.as_slice()).map_err(|_| Error::Config)?;
        let (options, inbound) = self.inbound(server_options(policy)?, secret, reject_port)?;
        // No "direct" fallback: every TCP session and UDP target goes
        // through a host outbound with explicit authorization.
        let document = json!({
            "log": log_options(),
            "inbounds": [inbound],
            "outbounds": [{ "type": "waymesh-egress", "tag": "gated" }],
            "route": { "final": "gated" }
        });
        Ok((options, Config::Json(document.to_string())))
    }

    fn inbound(
        &self,
        options: Options,
        secret: &str,
        reject_port: Option<u16>,
    ) -> Result<(Options, Value), Error> {
        let mut inbound = json!({
            "type": self.protocol, "tag": "in",
            "listen": self.listen.ip(), "listen_port": self.listen.port(),
            "udp_timeout": "120s",
            "tls": { "enabled": true, "min_version": "1.3",
                     "certificate": self.certificate_pem, "key": self.key_pem.expose_secret() }
        });
        let user = match self.protocol {
            Protocol::Wireguard => return Err(Error::Config),
            Protocol::Socks => return crate::socks::server(options, self, secret),
            Protocol::Vless | Protocol::Vmess => json!({"name": "device", "uuid": self.uuid}),
            Protocol::Trojan | Protocol::Hysteria2 | Protocol::Anytls => {
                json!({"name": "device", "password": secret})
            }
            Protocol::Tuic => json!({"name": "device", "uuid": self.uuid, "password": secret}),
            Protocol::Sail => {
                // Sail requires a fallback. Only http/1.1 may negotiate,
                // so no connection can select the reserved reject entry.
                // Its target is also bound locally without a listener.
                let port = reject_port.ok_or(Error::Config)?;
                inbound["tls"]["alpn"] = json!(["http/1.1"]);
                inbound["fallback_for_alpn"] = json!({
                    "waymesh-reject": {"server": "127.0.0.1", "server_port": port}
                });
                json!({"name": "device", "token": secret})
            }
            Protocol::Http => {
                inbound["version"] = json!(1);
                inbound["require_auth"] = json!(true);
                json!({"username": "device", "password": secret})
            }
        };
        inbound["users"] = json!([user]);
        Ok((options, inbound))
    }
}
