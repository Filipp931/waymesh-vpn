#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod availability;
pub mod delivery;
pub mod owner;
mod primary;
pub mod quorum;
pub mod signed;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub use primary::{Checkpoint, ExternalFence, PrimaryGroup, Writer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use waymesh_policy::Policy;

/// A compare-and-set against the whole configuration, including revocations.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub network_id: Uuid,
    pub expected_version: u64,
    pub change: Change,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    PublishPolicy { policy: Policy },
    Assign { device: Uuid, policy_group: String },
    Revoke { device: Uuid },
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Error {
    #[error("invalid network, device or node identifier")]
    InvalidId,
    #[error("network mismatch")]
    WrongNetwork,
    #[error("expected version differs from the committed version")]
    Conflict,
    #[error("revision exhausted")]
    Exhausted,
    #[error("invalid or stale policy, or an assigned group would be missing")]
    InvalidPolicy,
    #[error("group missing from the current policy")]
    UnknownGroup,
    #[error("device has been permanently revoked")]
    Revoked,
    #[error("invalid voter or standby configuration")]
    Membership,
    #[error("wrong writer or fencing epoch")]
    WrongWriter,
    #[error("external fencing does not match the latest primary checkpoint")]
    FenceMismatch,
    #[error("invalid or untrusted snapshot")]
    Snapshot,
    #[error("refusing a rollback or divergent state")]
    Rollback,
    #[error("only a leader can accept proposals")]
    NotLeader,
    #[error("Raft operation failed")]
    Raft,
    #[error("Raft store unavailable, locked or invalid")]
    Store,
    #[error("invalid encoding")]
    Encoding,
    #[error("operation unavailable in this replication mode")]
    Mode,
    #[error("invalid owner key or signature")]
    Signature,
    #[error("record exceeds the size limit")]
    TooLarge,
}

// Check the whole SQLite namespace before creating a file. Reopening must
// preserve any recovery journals, but a paired database must never alias one.
fn database_slot(path: &Path, paired: Option<&Path>, create: bool) -> bool {
    ["", "-journal", "-wal", "-shm"].iter().all(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if paired.is_some_and(|p| name.eq_ignore_ascii_case(p.as_os_str())) {
            return false;
        }
        !create
            || matches!(std::fs::symlink_metadata(name), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    })
}

// The public-policy snapshot DTO stays independent of the signed record format.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Data {
    version: u64,
    policy: Option<Policy>,
    assignments: BTreeMap<Uuid, String>,
    revoked: BTreeSet<Uuid>,
}

/// A local view of applied decisions. This does not certify freshness.
/// In signed mode only the network, version, owner key and signed snapshot
/// are meaningful. Public policy getters cannot authorize any access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Configuration {
    network_id: Uuid,
    data: Data,
    signed: Option<Box<signed::Authority>>,
}

impl Configuration {
    fn new(network_id: Uuid) -> Result<Self, Error> {
        if network_id.is_nil() {
            return Err(Error::InvalidId);
        }
        Ok(Self {
            network_id,
            data: Data::default(),
            signed: None,
        })
    }

    pub fn network_id(&self) -> Uuid {
        self.network_id
    }

    pub fn version(&self) -> u64 {
        self.data.version
    }

    pub fn policy(&self) -> Option<&Policy> {
        self.data.policy.as_ref()
    }

    pub fn group(&self, device: Uuid) -> Option<&str> {
        self.data.assignments.get(&device).map(String::as_str)
    }

    pub fn is_revoked(&self, device: Uuid) -> bool {
        self.data.revoked.contains(&device)
    }

    fn next_version(&self) -> Result<u64, Error> {
        self.version().checked_add(1).ok_or(Error::Exhausted)
    }

    fn check(&self, command: &Command) -> Result<(), Error> {
        if self.signed.is_some() {
            return Err(Error::Mode);
        }
        if command.network_id != self.network_id {
            return Err(Error::WrongNetwork);
        }
        if command.expected_version != self.version() {
            return Err(Error::Conflict);
        }
        match &command.change {
            Change::PublishPolicy { policy } => {
                if self.policy().is_some_and(|p| p.revision >= policy.revision) {
                    return Err(Error::InvalidPolicy);
                }
                check_policy(Some(policy), &self.data.assignments)?;
            }
            Change::Assign {
                device,
                policy_group,
            } => {
                self.check_device(*device)?;
                if !self.policy().is_some_and(|p| has_group(p, policy_group)) {
                    return Err(Error::UnknownGroup);
                }
            }
            Change::Revoke { device } => self.check_device(*device)?,
        }
        Ok(())
    }

    fn check_device(&self, device: Uuid) -> Result<(), Error> {
        if device.is_nil() {
            return Err(Error::InvalidId);
        }
        if self.is_revoked(device) {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    // Both primary and Raft public-policy writes enter through this method.
    fn apply(&mut self, command: Command) -> Result<u64, Error> {
        self.check(&command)?;
        let version = self.next_version()?;
        match command.change {
            Change::PublishPolicy { policy } => self.data.policy = Some(policy),
            Change::Assign {
                device,
                policy_group,
            } => {
                self.data.assignments.insert(device, policy_group);
            }
            Change::Revoke { device } => {
                self.data.assignments.remove(&device);
                self.data.revoked.insert(device);
            }
        }
        self.data.version = version;
        Ok(version)
    }
}

// A historical entry can be well formed even when it loses a concurrent CAS.
// Check the version and link only when applying the committed prefix.
fn validate_entry(
    network_id: Uuid,
    owner_key: Option<[u8; 32]>,
    bytes: &[u8],
) -> Result<(), Error> {
    if let Some(key) = owner_key {
        signed::SignedSnapshot::from_bytes(network_id, key, bytes)?;
    } else {
        let command: Command = serde_json::from_slice(bytes).map_err(|_| Error::Store)?;
        if command.network_id != network_id {
            return Err(Error::WrongNetwork);
        }
    }
    Ok(())
}

fn has_group(policy: &Policy, id: &str) -> bool {
    policy.groups.iter().any(|g| g.id == id)
}

fn check_policy(
    policy: Option<&Policy>,
    assignments: &BTreeMap<Uuid, String>,
) -> Result<(), Error> {
    if let Some(policy) = policy {
        policy.validate().map_err(|_| Error::InvalidPolicy)?;
    }
    if assignments
        .values()
        .any(|g| !policy.is_some_and(|p| has_group(p, g)))
    {
        return Err(Error::InvalidPolicy);
    }
    Ok(())
}
