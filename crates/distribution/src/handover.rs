//! Bind a migration to one trusted group cache. Persist its checkpoint after
//! every refresh, including forks. Supply current Unix time at each decision.
//!
//! The transport adapter authenticates each device, probes the exact signed
//! address over an authenticated channel and reports the observed peer. Keep
//! the committed [Binding] until [Probe::complete] returns a new one. Reserve
//! each flow through [Binding::open] and authenticate that connection too.
//! This module neither performs I/O nor verifies a transport transcript.

use std::net::SocketAddr;

use thiserror::Error;
use waymesh_migration::{Coordinator, Event, Grant, Node, Session, Target, Ticket};

use crate::{Cache, Endpoint, Error as DirectoryError};

#[derive(Debug, Error, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    #[error(transparent)]
    Migration(#[from] waymesh_migration::Error),
    #[error("route does not match the authorized directory endpoint")]
    Mismatch,
    #[error("no successful authenticated exchange on the specified path")]
    Unverified,
}

/// Trusted adapter input. A successful handshake alone cannot move traffic.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ProbeResult {
    Failed,
    HandshakeOnly,
    /// An authenticated application request and response through this endpoint.
    Exchange {
        address: SocketAddr,
        identity: Node,
    },
}

impl ProbeResult {
    fn verifies(self, endpoint: &Endpoint) -> bool {
        self == Self::Exchange {
            address: endpoint.address,
            identity: Node(endpoint.identity),
        }
    }
}

/// A verified route for one grant. Its signed endpoint must remain advertised.
#[derive(Debug)]
pub struct Binding {
    grant: Grant,
    endpoint: Endpoint,
    issuer: [u8; 32],
    version: u64,
    digest: [u8; 32],
}

impl Binding {
    /// Bind an already committed deployment to its observed data path.
    pub fn bootstrap(
        cache: &Cache,
        now: u64,
        coordinator: &Coordinator,
        grant: &Grant,
        observed: ProbeResult,
    ) -> Result<Self, Error> {
        let binding = Self::resolve(cache, now, grant, coordinator.route(grant)?, false)?;
        if !observed.verifies(&binding.endpoint) {
            return Err(Error::Unverified);
        }
        Ok(binding)
    }

    fn resolve(
        cache: &Cache,
        now: u64,
        grant: &Grant,
        target: Target,
        activating: bool,
    ) -> Result<Self, Error> {
        let directory = cache.current(now)?;
        if directory.network_id != grant.network_id || directory.group != grant.group {
            return Err(DirectoryError::Scope.into());
        }
        let node = directory
            .nodes
            .iter()
            .find(|node| node.id == grant.server)
            .ok_or(Error::Mismatch)?;
        // New deployments must be the latest announcement. A verified route
        // may keep serving while a replacement is still under test.
        let endpoint = match &node.replacement {
            Some(next) if activating || next.generation == target.generation => next,
            _ => &node.active,
        };
        if endpoint.generation != target.generation || endpoint.identity != target.node.0 {
            return Err(Error::Mismatch);
        }
        let trust = cache.trust();
        let checkpoint = trust.minimum.as_ref().ok_or(DirectoryError::Trust)?;
        Ok(Self {
            grant: grant.clone(),
            endpoint: endpoint.clone(),
            issuer: trust.issuer,
            version: checkpoint.version(),
            digest: checkpoint.digest.ok_or(DirectoryError::Fork)?,
        })
    }

    fn refresh(
        &mut self,
        cache: &Cache,
        now: u64,
        target: Target,
        activating: bool,
    ) -> Result<(), Error> {
        let next = Self::resolve(cache, now, &self.grant, target, activating)?;
        if next.issuer != self.issuer {
            return Err(DirectoryError::Trust.into());
        }
        if next.version < self.version {
            return Err(DirectoryError::Rollback.into());
        }
        if next.version == self.version && next.digest != self.digest {
            return Err(DirectoryError::Fork.into());
        }
        if next.endpoint != self.endpoint {
            return Err(Error::Mismatch);
        }
        *self = next;
        Ok(())
    }

    /// Reserve before dialing. Use the exact returned endpoint. Close the
    /// session on dial or authentication failure and when the flow finishes.
    pub fn open(
        &mut self,
        cache: &Cache,
        now: u64,
        coordinator: &mut Coordinator,
        expected: u64,
        grant: &Grant,
    ) -> Result<(Session, Endpoint), Error> {
        if self.grant != *grant {
            return Err(waymesh_migration::Error::Denied.into());
        }
        self.refresh(cache, now, coordinator.route(grant)?, false)?;
        let session = coordinator.open(expected, grant)?;
        Ok((session, self.endpoint.clone()))
    }
}

/// A single applied ticket and the signed address selected for its path test.
#[derive(Debug)]
pub struct Probe {
    ticket: Ticket,
    candidate: Binding,
}

impl Probe {
    pub fn prepare(
        cache: &Cache,
        now: u64,
        coordinator: &Coordinator,
        ticket: &Ticket,
    ) -> Result<Self, Error> {
        coordinator.probe_ready(ticket)?;
        Ok(Self {
            ticket: ticket.clone(),
            candidate: Binding::resolve(cache, now, &ticket.grant, ticket.target, true)?,
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.candidate.endpoint
    }

    /// Recheck both the directory and publication after the exchange.
    /// A failed probe records Failed and requires a fresh ticket.
    pub fn complete(
        mut self,
        cache: &Cache,
        now: u64,
        coordinator: &mut Coordinator,
        expected: u64,
        observed: ProbeResult,
    ) -> Result<Binding, Error> {
        coordinator.probe_ready(&self.ticket)?;
        self.candidate
            .refresh(cache, now, self.ticket.target, true)?;
        if !observed.verifies(self.endpoint()) {
            coordinator.report(expected, &self.ticket, Event::Failed)?;
            return Err(Error::Unverified);
        }
        coordinator.report(
            expected,
            &self.ticket,
            Event::PathVerified(self.ticket.target.node),
        )?;
        Ok(self.candidate)
    }
}
