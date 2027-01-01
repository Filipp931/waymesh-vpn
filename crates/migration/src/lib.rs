#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;
pub use uuid::Uuid;
use waymesh_policy::valid_id;

/// Public identity fingerprint of a provisioned, authenticated server.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Node(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub generation: u64,
    pub node: Node,
}

/// Exact authorization supplied by the access and policy adapters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub network_id: Uuid,
    /// Stable `Channel.node`, shared by the server's transports.
    pub server: String,
    pub device: Uuid,
    pub group: String,
    pub access_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ticket {
    pub grant: Grant,
    pub target: Target,
    /// Unique delivery attempt, even for retries of the same generation.
    pub publication: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub grant: Grant,
    pub target: Target,
    pub opened_at_revision: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Connectivity {
    Online,
    Offline,
    UpdateSourceUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    Pending,
    Published,
    Downloaded,
    Applied,
    Verified,
    Failed,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Downloaded,
    Applied,
    /// The caller authenticated this identity on the tested data path.
    PathVerified(Node),
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Client {
    pub grant: Grant,
    pub connectivity: Connectivity,
    pub progress: Progress,
    pub serving: Option<Target>,
    publication: u64,
}

impl Client {
    fn authorizes(&self, grant: &Grant) -> bool {
        self.grant == *grant && self.progress != Progress::Revoked
    }

    fn check_delivery(&self, ticket: &Ticket, target: Target) -> Result<(), Error> {
        if ticket.target != target || ticket.publication != self.publication {
            return Err(Error::Stale);
        }
        if self.connectivity == Connectivity::Offline {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Graceful,
    Emergency,
}

/// Emergency retirement invalidates exactly these routes and sessions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Impact {
    /// Routes still using an older generation, including after rollback.
    pub devices: Vec<Uuid>,
    /// Pinned sessions on the retiring identity, across all generations.
    pub sessions: Vec<Session>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Error {
    #[error("invalid or conflicting deployment")]
    InvalidPlan,
    #[error("stale coordinator revision")]
    Conflict,
    #[error("revision exhausted")]
    Exhausted,
    #[error("invalid, stale or revoked device authorization")]
    Denied,
    #[error("delivery attempt or session mismatch")]
    Stale,
    #[error("unexpected transition")]
    OutOfOrder,
    #[error("device, update source or verified route unavailable")]
    Unavailable,
    #[error("the previous node is still required")]
    InUse,
}

/// One serialized writer per logical server. All checks precede mutation.
pub struct Coordinator {
    revision: u64,
    target: Target,
    previous: Option<Node>,
    used: BTreeSet<Node>,
    clients: BTreeMap<Uuid, Client>,
    sessions: BTreeMap<u64, Session>,
}

impl Coordinator {
    /// Bootstrap from one known-good deployment with no untracked sessions.
    pub fn new(
        generation: u64,
        node: Node,
        grants: impl IntoIterator<Item = Grant>,
    ) -> Result<Self, Error> {
        let target = Target { generation, node };
        let mut clients = BTreeMap::new();
        let mut grants = grants.into_iter();
        let first = grants.next().ok_or(Error::InvalidPlan)?;
        if generation == 0
            || node.0 == [0; 32]
            || first.network_id.is_nil()
            || !valid_id(&first.server)
        {
            return Err(Error::InvalidPlan);
        }
        for grant in std::iter::once(first.clone()).chain(grants) {
            if grant.network_id != first.network_id
                || grant.server != first.server
                || grant.device.is_nil()
                || !valid_id(&grant.group)
                || grant.access_revision == 0
                || clients.contains_key(&grant.device)
            {
                return Err(Error::InvalidPlan);
            }
            clients.insert(
                grant.device,
                Client {
                    grant,
                    connectivity: Connectivity::Online,
                    progress: Progress::Verified,
                    serving: Some(target),
                    publication: 0,
                },
            );
        }
        Ok(Self {
            revision: 1,
            target,
            previous: None,
            used: BTreeSet::from([node]),
            clients,
            sessions: BTreeMap::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn target(&self) -> Target {
        self.target
    }

    pub fn previous(&self) -> Option<Node> {
        self.previous
    }

    pub fn client(&self, device: Uuid) -> Option<&Client> {
        self.clients.get(&device)
    }

    pub fn is_bound(&self, session: &Session) -> bool {
        self.sessions.get(&session.opened_at_revision) == Some(session)
    }

    fn next(&self, expected: u64) -> Result<u64, Error> {
        if self.revision != expected {
            return Err(Error::Conflict);
        }
        expected.checked_add(1).ok_or(Error::Exhausted)
    }

    fn authorized(&self, grant: &Grant) -> Result<&Client, Error> {
        self.clients
            .get(&grant.device)
            .filter(|c| c.authorizes(grant))
            .ok_or(Error::Denied)
    }

    fn authorized_mut(&mut self, grant: &Grant) -> Result<&mut Client, Error> {
        self.clients
            .get_mut(&grant.device)
            .filter(|c| c.authorizes(grant))
            .ok_or(Error::Denied)
    }

    /// The supplied grants must exactly cover credentials provisioned on the candidate.
    pub fn plan(
        &mut self,
        expected: u64,
        node: Node,
        provisioned: impl IntoIterator<Item = Grant>,
    ) -> Result<Target, Error> {
        let revision = self.next(expected)?;
        if self.previous.is_some() || self.used.contains(&node) || node.0 == [0; 32] {
            return Err(Error::InvalidPlan);
        }
        let mut devices = BTreeSet::new();
        for grant in provisioned {
            self.authorized(&grant)?;
            if !devices.insert(grant.device) {
                return Err(Error::InvalidPlan);
            }
        }
        if devices.is_empty()
            || self
                .clients
                .values()
                .any(|c| c.progress != Progress::Revoked && !devices.contains(&c.grant.device))
        {
            return Err(Error::InvalidPlan);
        }
        self.retarget(revision, node)
    }

    /// Issue a strictly newer profile pointing back to the still-live previous node.
    pub fn rollback(&mut self, expected: u64) -> Result<Target, Error> {
        let revision = self.next(expected)?;
        let node = self.previous.ok_or(Error::OutOfOrder)?;
        self.retarget(revision, node)
    }

    fn retarget(&mut self, revision: u64, node: Node) -> Result<Target, Error> {
        let generation = self
            .target
            .generation
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.previous = Some(self.target.node);
        self.target = Target { generation, node };
        self.used.insert(node);
        for c in self
            .clients
            .values_mut()
            .filter(|c| c.progress != Progress::Revoked)
        {
            c.progress = Progress::Pending;
        }
        self.revision = revision;
        Ok(self.target)
    }

    pub fn connectivity(
        &mut self,
        expected: u64,
        grant: &Grant,
        state: Connectivity,
    ) -> Result<(), Error> {
        let revision = self.next(expected)?;
        self.authorized_mut(grant)?.connectivity = state;
        self.revision = revision;
        Ok(())
    }

    /// Record availability of a profile for this device. Delivery can happen later.
    pub fn publish(&mut self, expected: u64, grant: &Grant) -> Result<Ticket, Error> {
        let publication = self.next(expected)?;
        let c = self.authorized_mut(grant)?;
        if !matches!(c.progress, Progress::Pending | Progress::Failed) {
            return Err(Error::OutOfOrder);
        }
        c.progress = Progress::Published;
        c.publication = publication;
        self.revision = publication;
        Ok(Ticket {
            grant: grant.clone(),
            target: self.target,
            publication,
        })
    }

    /// Validate the exact delivery attempt before initiating a path test.
    pub fn probe_ready(&self, ticket: &Ticket) -> Result<(), Error> {
        let c = self.authorized(&ticket.grant)?;
        c.check_delivery(ticket, self.target)?;
        if c.progress != Progress::Applied {
            return Err(Error::OutOfOrder);
        }
        Ok(())
    }

    pub fn report(&mut self, expected: u64, ticket: &Ticket, event: Event) -> Result<(), Error> {
        let revision = self.next(expected)?;
        let target = self.target;
        let c = self.authorized_mut(&ticket.grant)?;
        c.check_delivery(ticket, target)?;
        if event == Event::Downloaded && c.connectivity == Connectivity::UpdateSourceUnavailable {
            return Err(Error::Unavailable);
        }
        c.progress = match (c.progress, event) {
            (Progress::Published, Event::Downloaded) => Progress::Downloaded,
            (Progress::Downloaded, Event::Applied) => Progress::Applied,
            (Progress::Applied, Event::PathVerified(identity)) if identity == target.node => {
                c.serving = Some(target);
                Progress::Verified
            }
            (Progress::Published | Progress::Downloaded | Progress::Applied, Event::Failed)
            | (Progress::Applied, Event::PathVerified(_)) => Progress::Failed,
            _ => return Err(Error::OutOfOrder),
        };
        self.revision = revision;
        Ok(())
    }

    /// Preview the target for a new binding without reserving it.
    pub fn route(&self, grant: &Grant) -> Result<Target, Error> {
        let c = self.authorized(grant)?;
        if c.connectivity == Connectivity::Offline {
            return Err(Error::Unavailable);
        }
        c.serving.ok_or(Error::Unavailable)
    }

    /// Reserve a binding before opening the stream. Close it if the dial fails.
    pub fn open(&mut self, expected: u64, grant: &Grant) -> Result<Session, Error> {
        let revision = self.next(expected)?;
        let session = Session {
            grant: grant.clone(),
            target: self.route(grant)?,
            opened_at_revision: revision,
        };
        self.sessions.insert(revision, session.clone());
        self.revision = revision;
        Ok(session)
    }

    pub fn close(&mut self, expected: u64, session: &Session) -> Result<(), Error> {
        let revision = self.next(expected)?;
        if !self.is_bound(session) {
            return Err(Error::Stale);
        }
        self.sessions.remove(&session.opened_at_revision);
        self.revision = revision;
        Ok(())
    }

    /// Disable new bindings immediately and return all bindings to terminate.
    pub fn revoke(&mut self, expected: u64, grant: &Grant) -> Result<Vec<Session>, Error> {
        let revision = self.next(expected)?;
        let c = self.authorized_mut(grant)?;
        c.progress = Progress::Revoked;
        c.serving = None;
        self.revision = revision;
        Ok(self
            .sessions
            .extract_if(.., |_, s| s.grant.device == grant.device)
            .map(|(_, s)| s)
            .collect())
    }

    pub fn impact(&self) -> Result<Impact, Error> {
        let previous = self.previous.ok_or(Error::OutOfOrder)?;
        Ok(Impact {
            devices: self
                .clients
                .values()
                .filter(|c| c.serving.is_some_and(|t| t != self.target))
                .map(|c| c.grant.device)
                .collect(),
            sessions: self
                .sessions
                .values()
                .filter(|s| s.target.node == previous)
                .cloned()
                .collect(),
        })
    }

    pub fn retire(&mut self, expected: u64, mode: Mode) -> Result<Impact, Error> {
        let revision = self.next(expected)?;
        let impact = self.impact()?;
        if mode == Mode::Graceful && (!impact.devices.is_empty() || !impact.sessions.is_empty()) {
            return Err(Error::InUse);
        }
        for device in &impact.devices {
            self.clients.get_mut(device).expect("known device").serving = None;
        }
        for session in &impact.sessions {
            self.sessions.remove(&session.opened_at_revision);
        }
        self.previous = None;
        self.revision = revision;
        Ok(impact)
    }
}
