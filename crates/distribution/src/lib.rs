#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod handover;
mod https;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use waymesh_policy::valid_id;

const DOMAIN: &[u8] = b"waymesh/server-directory/v1\0";
const SIGNATURE_LEN: usize = 64;
const MAX_BYTES: usize = 64 * 1024;
const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;
const MAX_TRACKED_IDS: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub generation: u64,
    pub address: SocketAddr,
    /// Fingerprint of the server identity the caller must authenticate.
    pub identity: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Stable logical server name, matching Channel.node in the policy.
    pub id: String,
    pub active: Endpoint,
    pub replacement: Option<Endpoint>,
}

impl Node {
    // Both the active server and the latest advertised target must move
    // forward. A promotion may reuse exactly the announced candidate.
    fn follows(&self, prior: &Self) -> bool {
        let last = prior.replacement.as_ref().unwrap_or(&prior.active);
        let latest = self.replacement.as_ref().unwrap_or(&self.active);
        (self.active == prior.active
            || self.active == *last
            || self.active.generation > last.generation)
            && (latest == last || latest.generation > last.generation)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    pub network_id: Uuid,
    pub group: String,
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub mirrors: Vec<String>,
    pub nodes: Vec<Node>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    version: u64,
    // A detected fork blocks the entire version, even after restart.
    digest: Option<[u8; 32]>,
    previous_mirrors: Vec<String>,
    // Keep an ID's generation floor when it leaves and later rejoins a group.
    history: BTreeMap<String, Node>,
}

impl Checkpoint {
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// Provision independently. Persist the entire updated value in trusted storage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub network_id: Uuid,
    pub group: String,
    pub issuer: [u8; 32],
    pub mirrors: Vec<String>,
    pub minimum: Option<Checkpoint>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum Error {
    #[error("invalid mirror set")]
    Mirrors,
    #[error("invalid trust anchor")]
    Trust,
    #[error("malformed or oversized directory")]
    Invalid,
    #[error("signature verification failed")]
    Signature,
    #[error("wrong network or group")]
    Scope,
    #[error("directory outside its validity interval")]
    Time,
    #[error("directory version or endpoint generation violates trusted history")]
    Rollback,
    #[error("different signed payloads at the same version")]
    Fork,
    #[error("no usable directory")]
    Unavailable,
    #[error("could not initialize HTTPS or read the clock")]
    Runtime,
}

fn urls(mirrors: &[String]) -> Result<Vec<Url>, Error> {
    if !(2..=6).contains(&mirrors.len()) {
        return Err(Error::Mirrors);
    }
    let mut hosts = BTreeSet::new();
    let mut result = Vec::new();
    for raw in mirrors {
        if raw.len() > 512
            || !raw.starts_with("https://")
            || !raw
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b":/.-_[]".contains(&c))
        {
            return Err(Error::Mirrors);
        }
        let url = Url::parse(raw).map_err(|_| Error::Mirrors)?;
        let host = url.host_str().ok_or(Error::Mirrors)?.trim_end_matches('.');
        if host.is_empty()
            || url.port() == Some(0)
            || !hosts.insert(host.to_owned())
            || !(url.as_str() == raw || url.as_str() == format!("{raw}/"))
        {
            return Err(Error::Mirrors);
        }
        result.push(url);
    }
    Ok(result)
}

impl Directory {
    fn validate(&self) -> Result<(), Error> {
        if self.network_id.is_nil()
            || !valid_id(&self.group)
            || self.version == 0
            || !(1..=128).contains(&self.nodes.len())
            || !(1..=MAX_LIFETIME).contains(&self.expires_at.saturating_sub(self.issued_at))
        {
            return Err(Error::Invalid);
        }
        urls(&self.mirrors)?;
        let mut ids = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for node in &self.nodes {
            if !valid_id(&node.id)
                || !ids.insert(&node.id)
                || node
                    .replacement
                    .as_ref()
                    .is_some_and(|next| next.generation <= node.active.generation)
            {
                return Err(Error::Invalid);
            }
            for endpoint in std::iter::once(&node.active).chain(&node.replacement) {
                let ip = endpoint.address.ip().to_canonical();
                if endpoint.generation == 0
                    || endpoint.identity == [0; 32]
                    || !identities.insert(endpoint.identity)
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                    || matches!(endpoint.address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
                    || endpoint.address.port() == 0
                    || !addresses.insert((ip, endpoint.address.port()))
                {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }

    fn fresh(&self, now: u64) -> Result<(), Error> {
        if (self.issued_at..self.expires_at).contains(&now) {
            Ok(())
        } else {
            Err(Error::Time)
        }
    }

    /// Offline publisher operation. Distribute this exact byte string to all mirrors.
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut bytes = vec![0; SIGNATURE_LEN];
        bytes.extend_from_slice(DOMAIN);
        serde_json::to_writer(&mut bytes, self).map_err(|_| Error::Invalid)?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let (prefix, payload) = bytes.split_at_mut(SIGNATURE_LEN);
        prefix.copy_from_slice(&key.sign(payload).to_bytes());
        Ok(bytes)
    }
}

/// The origin of the selected directory after a refresh.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Mirror,
    Cached,
}

pub struct Cache {
    trust: Trust,
    key: VerifyingKey,
    current: Option<(Directory, Vec<u8>)>,
}

impl Cache {
    pub fn new(trust: Trust) -> Result<Self, Error> {
        urls(&trust.mirrors)?;
        let key = VerifyingKey::from_bytes(&trust.issuer).map_err(|_| Error::Trust)?;
        if key.is_weak() || trust.network_id.is_nil() || !valid_id(&trust.group) {
            return Err(Error::Trust);
        }
        if let Some(minimum) = &trust.minimum {
            urls(&minimum.previous_mirrors)?;
            if minimum.version == 0 || minimum.history.len() > MAX_TRACKED_IDS {
                return Err(Error::Trust);
            }
        }
        Ok(Self {
            trust,
            key,
            current: None,
        })
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// Untrusted storage may hold these bytes. Restore with accept().
    pub fn snapshot(&self) -> Option<&[u8]> {
        self.current.as_ref().map(|(_, bytes)| bytes.as_slice())
    }

    pub fn current(&self, now: u64) -> Result<&Directory, Error> {
        if self
            .trust
            .minimum
            .as_ref()
            .is_some_and(|c| c.digest.is_none())
        {
            return Err(Error::Fork);
        }
        let (directory, _) = self.current.as_ref().ok_or(Error::Unavailable)?;
        directory.fresh(now)?;
        Ok(directory)
    }

    /// A signed conflict invalidates the current entry and advances the trusted floor.
    /// Save trust() after every attempt, including Error::Fork.
    pub fn accept(&mut self, bytes: &[u8], now: u64) -> Result<(), Error> {
        let directory = self.verify(bytes)?;
        self.advance(directory, bytes, now)
    }

    fn verify(&self, bytes: &[u8]) -> Result<Directory, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let (prefix, payload) = bytes
            .split_at_checked(SIGNATURE_LEN)
            .ok_or(Error::Invalid)?;
        let body = payload.strip_prefix(DOMAIN).ok_or(Error::Invalid)?;
        let signature = Signature::from_slice(prefix).map_err(|_| Error::Signature)?;
        self.key
            .verify_strict(payload, &signature)
            .map_err(|_| Error::Signature)?;
        let directory: Directory = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        if directory.network_id != self.trust.network_id || directory.group != self.trust.group {
            return Err(Error::Scope);
        }
        directory.validate()?;
        Ok(directory)
    }

    fn advance(&mut self, directory: Directory, bytes: &[u8], now: u64) -> Result<(), Error> {
        let version = directory.version;
        let digest = Some(Sha256::digest(&bytes[SIGNATURE_LEN..]).into());
        if let Some(minimum) = &self.trust.minimum {
            if version < minimum.version {
                return Err(Error::Rollback);
            }
            if version == minimum.version && digest != minimum.digest {
                self.quarantine(version);
                return Err(Error::Fork);
            }
        }
        directory.fresh(now)?;
        if self
            .trust
            .minimum
            .as_ref()
            .is_none_or(|c| version > c.version)
        {
            let mut history = self
                .trust
                .minimum
                .as_ref()
                .map(|c| c.history.clone())
                .unwrap_or_default();
            for node in &directory.nodes {
                if history.get(&node.id).is_some_and(|old| !node.follows(old)) {
                    return Err(Error::Rollback);
                }
                history.insert(node.id.clone(), node.clone());
            }
            if history.len() > MAX_TRACKED_IDS {
                return Err(Error::Invalid);
            }
            self.trust.minimum = Some(Checkpoint {
                version,
                digest,
                history,
                previous_mirrors: self.trust.mirrors.clone(),
            });
        }
        self.trust.mirrors.clone_from(&directory.mirrors);
        self.current = Some((directory, bytes.to_owned()));
        Ok(())
    }

    fn quarantine(&mut self, version: u64) {
        // On a later discovery of a fork, the first copy may already have
        // rotated the mirrors. Recover the set from before that publication.
        if let Some(c) = &self.trust.minimum
            && c.version == version
        {
            self.trust.mirrors.clone_from(&c.previous_mirrors);
        }
        let history = self
            .trust
            .minimum
            .take()
            .map(|c| c.history)
            .unwrap_or_default();
        self.trust.minimum = Some(Checkpoint {
            version,
            digest: None,
            history,
            previous_mirrors: self.trust.mirrors.clone(),
        });
        self.current = None;
    }
}
