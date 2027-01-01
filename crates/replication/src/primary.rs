use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Command, Configuration, Data, Error, check_policy};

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
        if primary == 0 || standby == Some(0) || standby == Some(primary) {
            return Err(Error::Membership);
        }
        Ok(Self {
            state: Configuration::new(network_id)?,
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
        self.state.data.version = self.state.next_version()?;
        self.standby = self.standby.map(|_| self.writer.node);
        self.writer = Writer {
            node: new_node,
            epoch,
        };
        Ok(self.writer)
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, Error> {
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
        if trusted.network_id != network_id {
            return Err(Error::WrongNetwork);
        }
        if <[u8; 32]>::from(Sha256::digest(bytes)) != trusted.digest {
            return Err(Error::Snapshot);
        }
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

    // Every replacement consumes a version. A two-node group can only swap
    // its existing roles, however many replacements the passive copy missed.
    fn can_follow(&self, previous: &Self) -> bool {
        let Some(epochs) = self.writer.epoch.checked_sub(previous.writer.epoch) else {
            return false;
        };
        let Some(versions) = self.state.version().checked_sub(previous.state.version()) else {
            return false;
        };
        if epochs > versions {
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
