use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::signed::{self, SignedSnapshot};
use crate::{Command, Configuration, Data, Error, check_policy};

const SIGNED_IMAGE: &[u8] = b"waymesh/signed-primary/v1\0";
const SIGNED_HEADER_BYTES: usize = SIGNED_IMAGE.len() + 16 + 32 + 3 * 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writer {
    pub node: u64,
    pub epoch: u64,
}

/// Preserve this separately from the snapshot in trusted, rollback-resistant storage.
/// A digest alone does not authenticate a backup or establish its freshness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub network_id: Uuid,
    pub version: u64,
    digest: [u8; 32],
}

impl Checkpoint {
    fn verify(&self, network: Uuid, bytes: &[u8]) -> Result<(), Error> {
        if self.network_id != network {
            return Err(Error::WrongNetwork);
        }
        if <[u8; 32]>::from(Sha256::digest(bytes)) != self.digest {
            return Err(Error::Snapshot);
        }
        Ok(())
    }
}

/// An operator assertion. Supply only after disabling the old writer externally
/// and obtaining its latest trusted checkpoint. No lease or timeout can prove this.
pub struct ExternalFence {
    pub disabled: Writer,
    pub last_commit: Checkpoint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    format: u8,
    network_id: Uuid,
    writer: Writer,
    standby: Option<u64>,
    data: Data,
}

/// Single-writer state for a standalone primary or primary with a passive copy.
/// The caller binds writer identity to an authenticated peer.
#[derive(Debug)]
pub struct PrimaryGroup {
    state: Configuration,
    writer: Writer,
    standby: Option<u64>,
}

impl PrimaryGroup {
    /// Bootstrap an empty network once. Use [Self::recover] for an existing network.
    pub fn new(network_id: Uuid, primary: u64, standby: Option<u64>) -> Result<Self, Error> {
        Self::bootstrap(network_id, primary, standby, None)
    }

    /// Pin the independently obtained Ed25519 public key, even before version one.
    pub fn new_signed(
        network_id: Uuid,
        primary: u64,
        standby: Option<u64>,
        owner: [u8; 32],
    ) -> Result<Self, Error> {
        Self::bootstrap(network_id, primary, standby, Some(owner))
    }

    fn bootstrap(
        network_id: Uuid,
        primary: u64,
        standby: Option<u64>,
        owner: Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        if primary == 0 || standby == Some(0) || standby == Some(primary) {
            return Err(Error::Membership);
        }
        Ok(Self {
            state: Configuration::bootstrap(network_id, owner)?,
            writer: Writer {
                node: primary,
                epoch: 1,
            },
            standby,
        })
    }

    pub fn configuration(&self) -> &Configuration {
        &self.state
    }

    pub fn writer(&self) -> Writer {
        self.writer
    }

    pub fn standby(&self) -> Option<u64> {
        self.standby
    }

    pub fn apply(&mut self, writer: Writer, command: Command) -> Result<u64, Error> {
        if self.writer != writer {
            return Err(Error::WrongWriter);
        }
        self.state.apply(command)
    }

    pub fn apply_signed(&mut self, writer: Writer, record: SignedSnapshot) -> Result<u64, Error> {
        if self.writer != writer {
            return Err(Error::WrongWriter);
        }
        self.state.check_signed(&record)?;
        self.state.set_verified(record)
    }

    /// The new writer must be the configured standby, if one exists.
    pub fn replace_primary(
        &mut self,
        new_node: u64,
        fence: ExternalFence,
    ) -> Result<Writer, Error> {
        if new_node == 0
            || new_node == self.writer.node
            || self.standby.is_some_and(|id| id != new_node)
        {
            return Err(Error::Membership);
        }
        if fence.disabled != self.writer || fence.last_commit != self.checkpoint()? {
            return Err(Error::FenceMismatch);
        }
        let epoch = self.writer.epoch.checked_add(1).ok_or(Error::Exhausted)?;
        // Signed versions belong exclusively to owner-signed snapshots.
        if self.state.owner_key().is_none() {
            self.state.data.version = self.state.next_version()?;
        }
        self.standby = self.standby.map(|_| self.writer.node);
        self.writer = Writer {
            node: new_node,
            epoch,
        };
        Ok(self.writer)
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, Error> {
        if let Some(owner) = self.state.owner_key() {
            let mut bytes = SIGNED_IMAGE.to_vec();
            bytes.extend_from_slice(self.state.network_id().as_bytes());
            bytes.extend_from_slice(&owner);
            bytes.extend_from_slice(&self.writer.node.to_be_bytes());
            bytes.extend_from_slice(&self.writer.epoch.to_be_bytes());
            bytes.extend_from_slice(&self.standby.unwrap_or_default().to_be_bytes());
            if let Some(record) = self.state.signed_snapshot() {
                bytes.extend_from_slice(&record.to_bytes());
            }
            return Ok(bytes);
        }
        serde_json::to_vec(&Image {
            format: 1,
            network_id: self.state.network_id(),
            writer: self.writer,
            standby: self.standby,
            data: self.state.data.clone(),
        })
        .map_err(|_| Error::Encoding)
    }

    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        Ok(Checkpoint {
            network_id: self.state.network_id(),
            version: self.state.version(),
            digest: Sha256::digest(self.snapshot()?).into(),
        })
    }

    /// Fail closed if the latest independent checkpoint cannot be matched exactly.
    pub fn recover(network_id: Uuid, trusted: Checkpoint, bytes: &[u8]) -> Result<Self, Error> {
        trusted.verify(network_id, bytes)?;
        let image: Image = serde_json::from_slice(bytes).map_err(|_| Error::Snapshot)?;
        let data = image.data;
        if image.format != 1
            || image.network_id != network_id
            || data.version != trusted.version
            || image.writer.epoch == 0
            || image.writer.epoch - 1 > data.version
            || data.revoked.contains(&Uuid::nil())
            || data
                .assignments
                .keys()
                .any(|id| id.is_nil() || data.revoked.contains(id))
        {
            return Err(Error::Snapshot);
        }
        check_policy(data.policy.as_ref(), &data.assignments)?;
        let mut group = Self::new(network_id, image.writer.node, image.standby)?;
        group.writer = image.writer;
        group.state.data = data;
        Ok(group)
    }

    /// Authenticate the head and require the latest independent checkpoint.
    /// The compact image carries no history before that trusted head.
    pub fn recover_signed(
        network_id: Uuid,
        owner: [u8; 32],
        trusted: Checkpoint,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        if !(SIGNED_HEADER_BYTES..=SIGNED_HEADER_BYTES + signed::MAX_RECORD_BYTES)
            .contains(&bytes.len())
        {
            return Err(Error::Snapshot);
        }
        trusted.verify(network_id, bytes)?;
        let mut input = bytes.strip_prefix(SIGNED_IMAGE).ok_or(Error::Snapshot)?;
        if Uuid::from_bytes(signed::take(&mut input)?) != network_id
            || signed::take::<32>(&mut input)? != owner
        {
            return Err(Error::Snapshot);
        }
        let node = u64::from_be_bytes(signed::take(&mut input)?);
        let epoch = u64::from_be_bytes(signed::take(&mut input)?);
        let standby = u64::from_be_bytes(signed::take(&mut input)?);
        if epoch == 0 {
            return Err(Error::Snapshot);
        }
        let mut group =
            Self::new_signed(network_id, node, (standby != 0).then_some(standby), owner)?;
        group.writer.epoch = epoch;
        if !input.is_empty() {
            let record = SignedSnapshot::from_bytes(network_id, owner, input)?;
            group.state.set_verified(record)?;
        }
        if group.state.version() != trusted.version {
            return Err(Error::Snapshot);
        }
        Ok(group)
    }

    // A two-node group can only swap its existing roles, however many
    // replacements the passive copy missed.
    fn can_follow(&self, previous: &Self) -> bool {
        let Some(epochs) = self.writer.epoch.checked_sub(previous.writer.epoch) else {
            return false;
        };
        let Some(versions) = self.state.version().checked_sub(previous.state.version()) else {
            return false;
        };
        if self.state.owner_key().is_none() && epochs > versions {
            return false;
        }
        match previous.standby {
            Some(id) if epochs % 2 == 1 => {
                self.writer.node == id && self.standby == Some(previous.writer.node)
            }
            Some(id) => self.writer.node == previous.writer.node && self.standby == Some(id),
            None => {
                self.standby.is_none()
                    && match epochs {
                        0 => self.writer.node == previous.writer.node,
                        1 => self.writer.node != previous.writer.node,
                        _ => true,
                    }
            }
        }
    }

    /// Catch up a passive copy from a trusted source without losing known revocations.
    pub fn install_snapshot(&mut self, trusted: Checkpoint, bytes: &[u8]) -> Result<(), Error> {
        if let Some(owner) = self.state.owner_key() {
            let next = Self::recover_signed(self.state.network_id(), owner, trusted, bytes)?;
            if !next.can_follow(self) {
                return Err(Error::Rollback);
            }
            // Writer changes alone can leave a signed head unchanged. Otherwise
            // require one direct successor, never a jump over unknown history.
            if next.state.version() == self.state.version() {
                if next.state.signed_snapshot() != self.state.signed_snapshot() {
                    return Err(Error::Rollback);
                }
            } else {
                self.state
                    .check_link(next.state.signed_snapshot().ok_or(Error::Rollback)?)
                    .map_err(|_| Error::Rollback)?;
            }
            *self = next;
            return Ok(());
        }
        let next = Self::recover(self.state.network_id(), trusted, bytes)?;
        let old = &self.state.data;
        let new = &next.state.data;
        if !next.can_follow(self)
            || (new.version == old.version && self.checkpoint()? != trusted)
            || !old.revoked.is_subset(&new.revoked)
            || old
                .assignments
                .keys()
                .any(|id| !new.assignments.contains_key(id) && !new.revoked.contains(id))
            || old.policy.as_ref().is_some_and(|p| {
                !new.policy
                    .as_ref()
                    .is_some_and(|q| q == p || q.revision > p.revision)
            })
        {
            return Err(Error::Rollback);
        }
        *self = next;
        Ok(())
    }
}
