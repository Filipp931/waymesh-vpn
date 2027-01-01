#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod auth;
mod backup;
mod db;
mod enrollment;
mod groups;
mod proof;

use std::net::IpAddr;

pub use auth::SESSION_TTL_SECS;
pub use backup::{BackupCheckpoint, BackupKey};
pub use db::AccessStore;
pub use enrollment::MAX_INVITE_TTL_SECS;
pub use proof::{Claim, DeviceProof, PROOF_WINDOW_SECS};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, Error>;

/// Safe error categories. Never forward database diagnostics or credentials to clients.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid request")]
    Invalid,
    #[error("owner is already initialized")]
    AlreadyInitialized,
    #[error("owner password must contain at least 15 characters and at most 1024 bytes")]
    WeakPassword,
    #[error("authentication failed")]
    Unauthorized,
    #[error("too many attempts, retry later")]
    Throttled,
    #[error("invite is invalid, expired or unavailable")]
    InvalidInvite,
    #[error("device proof is invalid or stale")]
    InvalidProof,
    #[error("request has already been used")]
    Replay,
    #[error("owner approval required")]
    Pending,
    #[error("device access denied")]
    Denied,
    #[error("record not found")]
    NotFound,
    #[error("record conflict or invalid state transition")]
    Conflict,
    #[error("incompatible access database")]
    Incompatible,
    #[error("control revision is below the required minimum")]
    Rollback,
    #[error("access storage unavailable")]
    Storage,
    #[error("password hashing or secure randomness unavailable")]
    Crypto,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Storage
    }
}

#[derive(Debug)]
pub struct Session {
    pub token: SecretString,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct Invite {
    pub id: Uuid,
    pub token: SecretString,
    pub expires_at: i64,
}

/// GET preview discloses no personal data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePreview {
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRights {
    /// Case-sensitive group ID resolved by the policy adapter.
    pub policy_group: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: Uuid,
    pub name: String,
    pub rights: GroupRights,
    pub version: u64,
    pub updated_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub id: Uuid,
    pub name: String,
    pub group_id: Uuid,
    pub membership_version: u64,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Pending,
    Approved,
    Rejected,
    Revoked,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub person_id: Uuid,
    pub public_key: [u8; 32],
    pub model: String,
    pub os: String,
    /// Observation from the transport, never an identity or authorization factor.
    pub peer_ip: IpAddr,
    pub requested_at: i64,
    pub status: DeviceStatus,
    pub updated_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub device_id: Uuid,
    pub person_id: Uuid,
    pub group_id: Uuid,
    pub membership_version: u64,
    pub group_version: u64,
    pub policy_group: String,
    pub control_revision: u64,
}

macro_rules! redacted_debug {
    ($($name:ident),+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(
    Person,
    Device,
    Profile,
    BackupCheckpoint,
    BackupKey,
    Claim,
    DeviceProof
);

fn validate_label(s: &str) -> Result<()> {
    if s.trim().is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn check_time(now: i64) -> Result<()> {
    if !(0..=i64::MAX - MAX_INVITE_TTL_SECS).contains(&now) {
        return Err(Error::Invalid);
    }
    Ok(())
}
