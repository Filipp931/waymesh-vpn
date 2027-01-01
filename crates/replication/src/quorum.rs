//! Raft adapter with a fixed set of three or more voters.
//! Call [Replica::drain] after each event. Deliver or drop the resulting opaque
//! messages. Only [Applied] with a successful result acknowledges a write.

mod disk;
pub mod transport;

use std::{collections::BTreeSet, path::Path, sync::Arc};

pub use disk::MemberCheckpoint;
use raft::{
    Config, RawNode, StateRole,
    eraftpb::{Entry, EntryType, Message, MessageType},
    storage::MemStorage,
};
use uuid::Uuid;

use crate::{Command, Configuration, Error, signed::SignedSnapshot};

pub(crate) const MAX_ENTRY_BYTES: usize = 256 * 1024;

/// Opaque message. Once bound to a [transport::Endpoint], a replica only
/// accepts messages received through that generation's authenticated channels.
pub struct Envelope {
    network_id: Uuid,
    owner_key: Option<[u8; 32]>,
    route: transport::Route,
    voters: Arc<BTreeSet<u64>>,
    inner: Message,
}

impl Envelope {
    pub fn from(&self) -> u64 {
        self.inner.from
    }
    pub fn to(&self) -> u64 {
        self.inner.to
    }
}

/// Match both coordinates. An isolated leader's index may be reused in a later term.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub term: u64,
    pub index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Applied {
    pub proposal: Proposal,
    pub result: Result<u64, Error>,
}

#[derive(Default)]
pub struct Events {
    pub messages: Vec<Envelope>,
    pub applied: Vec<Applied>,
}

/// A Raft member with an optional, exclusively held local journal.
pub struct Replica {
    node: RawNode<MemStorage>,
    voters: Arc<BTreeSet<u64>>,
    state: Configuration,
    disk: Option<disk::Journal>,
    binding: Option<transport::Binding>,
    failed: Option<Error>,
}

impl Replica {
    /// Bootstrap a volatile member. Every peer must start with the same voter set.
    pub fn new(network_id: Uuid, local: u64, voters: &[u64]) -> Result<Self, Error> {
        Self::bootstrap(Configuration::new(network_id)?, local, voters)
    }

    fn bootstrap(state: Configuration, local: u64, voters: &[u64]) -> Result<Self, Error> {
        let ids = Self::membership(local, voters)?;
        let storage = MemStorage::new_with_conf_state((ids.iter().copied(), vec![]));
        Self::open(state, local, ids, storage, None)
    }

    fn membership(local: u64, voters: &[u64]) -> Result<Arc<BTreeSet<u64>>, Error> {
        let ids = BTreeSet::from_iter(voters.iter().copied());
        if ids.len() < 3 || ids.len() != voters.len() || ids.contains(&0) || !ids.contains(&local) {
            return Err(Error::Membership);
        }
        Ok(Arc::new(ids))
    }

    /// Create a new member once. Never use to replace a lost store.
    pub fn create(
        path: impl AsRef<Path>,
        network_id: Uuid,
        local: u64,
        voters: &[u64],
    ) -> Result<Self, Error> {
        Self::create_member(
            path.as_ref(),
            Configuration::new(network_id)?,
            local,
            voters,
        )
    }

    /// Create a durable member accepting only snapshots signed by this owner.
    pub fn create_signed(
        path: impl AsRef<Path>,
        network_id: Uuid,
        local: u64,
        voters: &[u64],
        owner: [u8; 32],
    ) -> Result<Self, Error> {
        let state = Configuration::bootstrap(network_id, Some(owner))?;
        Self::create_member(path.as_ref(), state, local, voters)
    }

    fn create_member(
        path: &Path,
        state: Configuration,
        local: u64,
        voters: &[u64],
    ) -> Result<Self, Error> {
        let mut member = Self::bootstrap(state, local, voters)?;
        member.disk = Some(disk::Journal::create(
            path,
            &member.state,
            local,
            &member.voters,
        )?);
        Ok(member)
    }

    /// Recover a closed member against its independently retained checkpoint.
    /// Rebuild the local view without returning old acknowledgements.
    pub fn reopen(
        path: impl AsRef<Path>,
        network_id: Uuid,
        local: u64,
        voters: &[u64],
        trusted: MemberCheckpoint,
    ) -> Result<Self, Error> {
        Self::recover_member(
            path.as_ref(),
            Configuration::new(network_id)?,
            local,
            voters,
            trusted,
        )
    }

    /// Re-pin the owner independently of the journal and member checkpoint.
    pub fn reopen_signed(
        path: impl AsRef<Path>,
        network_id: Uuid,
        local: u64,
        voters: &[u64],
        owner: [u8; 32],
        trusted: MemberCheckpoint,
    ) -> Result<Self, Error> {
        let state = Configuration::bootstrap(network_id, Some(owner))?;
        Self::recover_member(path.as_ref(), state, local, voters, trusted)
    }

    fn recover_member(
        path: &Path,
        state: Configuration,
        local: u64,
        voters: &[u64],
        trusted: MemberCheckpoint,
    ) -> Result<Self, Error> {
        let ids = Self::membership(local, voters)?;
        let (disk, storage) = disk::Journal::reopen(path, &state, local, &ids, trusted)?;
        Self::open(state, local, ids, storage, Some(disk))
    }

    /// Persist this independently before forwarding any drained events.
    /// Volatile members have no durable checkpoint.
    pub fn checkpoint(&self) -> Option<MemberCheckpoint> {
        self.disk.as_ref().map(disk::Journal::checkpoint)
    }

    fn open(
        state: Configuration,
        local: u64,
        voters: Arc<BTreeSet<u64>>,
        storage: MemStorage,
        disk: Option<disk::Journal>,
    ) -> Result<Self, Error> {
        let config = Config {
            id: local,
            election_tick: 10,
            heartbeat_tick: 1,
            check_quorum: true,
            pre_vote: true,
            // At most one entry per append, including during catch-up.
            max_size_per_msg: 0,
            batch_append: false,
            ..Default::default()
        };
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let node = RawNode::new(&config, storage, &logger).map_err(|_| Error::Raft)?;
        let mut replica = Self {
            node,
            voters,
            state,
            disk,
            binding: None,
            failed: None,
        };
        let replay = replica.drain()?;
        debug_assert!(replay.messages.is_empty());
        Ok(replica)
    }

    /// Replay the retained in-memory log, keeping any journal locked.
    /// For recovery across process exits use [Self::reopen].
    pub fn restart(self) -> Result<Self, Error> {
        self.healthy()?;
        let mut replica = Self::open(
            Configuration::bootstrap(self.state.network_id(), self.state.owner_key())?,
            self.node.raft.id,
            self.voters,
            self.node.store().clone(),
            self.disk,
        )?;
        replica.binding = self.binding;
        Ok(replica)
    }

    pub fn configuration(&self) -> &Configuration {
        &self.state
    }

    /// A role hint only. The leader may already be isolated.
    pub fn is_leader(&self) -> bool {
        self.failed.is_none() && self.node.raft.state == StateRole::Leader
    }

    /// Advance the logical clock by one tick, without waiting.
    pub fn tick(&mut self) {
        if self.failed.is_none() {
            self.node.tick();
        }
    }

    pub fn receive(&mut self, message: Envelope) -> Result<(), Error> {
        self.healthy()?;
        if self.state.network_id() != message.network_id {
            return Err(Error::WrongNetwork);
        }
        if self.state.owner_key() != message.owner_key
            || message.route != transport::Route::inbound(self.binding)
            || self.voters != message.voters
            || message.to() != self.node.raft.id
            || !self.voters.contains(&message.from())
            || message.from() == message.to()
        {
            return Err(Error::Membership);
        }
        // Raft assumes a heartbeat never commits beyond this member's log,
        // and a leader can only receive acknowledgements of its own prefix.
        let m = &message.inner;
        let last = self.node.raft.raft_log.last_index();
        if (m.msg_type() == MessageType::MsgHeartbeat && m.commit > last)
            || (self.is_leader()
                && m.term == self.node.raft.term
                && m.msg_type() == MessageType::MsgAppendResponse
                && m.index > last)
        {
            return Err(Error::Raft);
        }
        self.node.step(message.inner).map_err(|_| Error::Raft)
    }

    /// Enqueue a proposal. Wait for the matching [Applied] before reporting success.
    pub fn propose(&mut self, command: Command) -> Result<Proposal, Error> {
        self.require_leader()?;
        self.state.check(&command)?;
        let bytes = serde_json::to_vec(&command).map_err(|_| Error::Encoding)?;
        self.enqueue(bytes)
    }

    /// Verify the owner's signature and current head before enqueueing.
    /// Concurrent proposals still race at commitment.
    pub fn propose_signed(&mut self, record: SignedSnapshot) -> Result<Proposal, Error> {
        self.require_leader()?;
        self.state.check_signed(&record)?;
        self.enqueue(record.to_bytes())
    }

    fn require_leader(&self) -> Result<(), Error> {
        self.healthy()?;
        if !self.is_leader() {
            return Err(Error::NotLeader);
        }
        Ok(())
    }

    fn enqueue(&mut self, bytes: Vec<u8>) -> Result<Proposal, Error> {
        // Keep the historical in-process public-policy API compatible.
        // Signed records have a stricter format limit in either transport.
        if self.binding.is_some() && bytes.len() > MAX_ENTRY_BYTES {
            return Err(Error::TooLarge);
        }
        self.node.propose(vec![], bytes).map_err(|_| Error::Raft)?;
        Ok(Proposal {
            term: self.node.raft.term,
            index: self.node.raft.raft_log.last_index(),
        })
    }

    /// Process all pending Raft work. A driver error is fatal to the replica.
    /// Business rejections are ordinary committed, deterministic results.
    pub fn drain(&mut self) -> Result<Events, Error> {
        self.healthy()?;
        self.process().inspect_err(|&err| self.failed = Some(err))
    }

    fn healthy(&self) -> Result<(), Error> {
        self.failed.map_or(Ok(()), Err)
    }

    fn process(&mut self) -> Result<Events, Error> {
        let mut events = Events::default();
        while self.node.has_ready() {
            let mut ready = self.node.ready();
            // The retained log is never compacted. Accepting an application
            // snapshot here without its Raft metadata would violate replay.
            if !ready.snapshot().is_empty() {
                return Err(Error::Snapshot);
            }
            if let Some(disk) = &mut self.disk
                && (ready.hs().is_some() || !ready.entries().is_empty())
            {
                disk.persist(&self.node.raft.hard_state(), ready.entries())?;
            }
            {
                let mut store = self.node.mut_store().wl();
                store.append(ready.entries()).map_err(|_| Error::Raft)?;
                if let Some(hard_state) = ready.hs() {
                    store.set_hardstate(hard_state.clone());
                }
            }
            let outbound = ready
                .take_messages()
                .into_iter()
                .chain(ready.take_persisted_messages());
            events.messages.extend(outbound.map(|m| self.envelope(m)));
            self.apply(ready.take_committed_entries(), &mut events)?;

            let mut light = self.node.advance(ready);
            if let Some(index) = light.commit_index() {
                if let Some(disk) = &mut self.disk {
                    disk.persist(&self.node.raft.hard_state(), &[])?;
                }
                self.node
                    .mut_store()
                    .wl()
                    .mut_hard_state()
                    .set_commit(index);
            }
            events
                .messages
                .extend(light.take_messages().into_iter().map(|m| self.envelope(m)));
            self.apply(light.take_committed_entries(), &mut events)?;
            self.node.advance_apply();
        }
        Ok(events)
    }

    fn envelope(&self, inner: Message) -> Envelope {
        Envelope {
            network_id: self.state.network_id(),
            owner_key: self.state.owner_key(),
            route: transport::Route::outbound(self.binding),
            voters: self.voters.clone(),
            inner,
        }
    }

    fn apply(&mut self, entries: Vec<Entry>, events: &mut Events) -> Result<(), Error> {
        for entry in entries {
            if entry.entry_type() != EntryType::EntryNormal {
                return Err(Error::Membership);
            }
            // Raft may append a no-op on a change of leader.
            if entry.data.is_empty() {
                continue;
            }
            let result = if let Some(key) = self.state.owner_key() {
                let record = SignedSnapshot::from_bytes(self.state.network_id(), key, &entry.data)?;
                if record.expected_version() < self.state.version() {
                    // A concurrent proposal won its CAS. This outcome replays too.
                    Err(Error::Conflict)
                } else {
                    // A jump or an impossible parent is never a legitimate race.
                    self.state
                        .check_link(&record)
                        .map_err(|_| Error::Rollback)?;
                    self.state.set_verified(record)
                }
            } else {
                let command = serde_json::from_slice(&entry.data).map_err(|_| Error::Encoding)?;
                self.state.apply(command)
            };
            events.applied.push(Applied {
                proposal: Proposal {
                    term: entry.term,
                    index: entry.index,
                },
                result,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod cluster_tls;
#[cfg(test)]
mod tests;
