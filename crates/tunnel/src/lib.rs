//! One Windows TUN adapter and its network changes, scoped to a worker.

use std::{collections::BTreeSet, net::SocketAddr};
use tokio::sync::{oneshot, watch};
use waymesh_engine::ChannelEndpoint;
use waymesh_link::Endpoint;

#[cfg(any(windows, all(test, target_os = "linux")))]
mod packets;
#[cfg(any(test, windows))]
mod plan;
#[cfg(any(test, windows))]
mod pool;
#[cfg(any(windows, all(test, target_os = "linux")))]
mod proxy;
pub mod split;
#[cfg(windows)]
mod windows;

pub const MAX_ENDPOINTS: usize = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolMode {
    Quality,
    Priority,
    /// Rotate the preferred server periodically, never per packet or per flow.
    RoundRobin,
}

/// Indices and bit positions refer to the caller's original endpoint order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolStatus {
    pub active: Option<u8>,
    pub healthy_mask: u8,
    /// Latest elapsed time for both authenticated probes on the active path.
    pub latency_ms: Option<u16>,
    /// Confirmed changes since readiness. An outage alone is not a switch.
    pub switches: u32,
}

pub fn validate_pool(endpoints: &[Endpoint]) -> Result<(), Error> {
    validate_pairs(endpoints, |ss| {
        ss.validate().map_err(|_| Error::Relay)?;
        Ok((ss.server, ss.port).into())
    })
}

pub fn validate_channels(endpoints: &[ChannelEndpoint]) -> Result<(), Error> {
    validate_pairs(endpoints, |endpoint| {
        endpoint.validate().map_err(|_| Error::Relay)?;
        if !endpoint.supports_datagrams() {
            return Err(Error::Relay);
        }
        Ok(endpoint.address())
    })?;
    // WireGuard learns a single UDP return path per peer. A second entry
    // with an alias IP or port would steal that path during standby probes.
    for (index, endpoint) in endpoints.iter().enumerate() {
        if let ChannelEndpoint::Vless(client) = endpoint
            && endpoints[..index].iter().any(|other| {
                matches!(other, ChannelEndpoint::Vless(config) if client.shares_wireguard_peer(config))
            })
        {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

fn validate_pairs<T>(
    endpoints: &[T],
    address: impl Fn(&T) -> Result<SocketAddr, Error>,
) -> Result<(), Error> {
    if !(1..=MAX_ENDPOINTS).contains(&endpoints.len()) {
        return Err(Error::Conflict);
    }
    let mut seen = BTreeSet::new();
    for endpoint in endpoints {
        let SocketAddr::V4(addr) = address(endpoint)? else {
            return Err(Error::Conflict);
        };
        if !waymesh_link::desktop::supports_server(*addr.ip()) || !seen.insert(addr) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("the tunnel requires 64-bit Windows on x86-64")]
    Unsupported,
    #[error("expected the protected Waymesh installation and pinned Wintun driver")]
    Driver,
    #[error("another tunnel, route overlap or unsupported uplink detected")]
    Conflict,
    #[error("could not configure the tunnel interface")]
    Interface,
    #[error("the physical gateway or VPN routes are unavailable")]
    Routing,
    #[error("the temporary network filters are unavailable")]
    Filtering,
    #[error("the relay did not authenticate both TCP and UDP")]
    Relay,
    #[error("the tunnel stopped unexpectedly")]
    Stopped,
    #[error("could not confirm network cleanup")]
    Cleanup,
}

/// Run in a dedicated elevated process. Dropping or sending on the shutdown
/// channel requests cleanup. Await this function before terminating the worker.
pub async fn run(
    endpoint: Endpoint,
    shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
) -> Result<(), Error> {
    run_pool(
        vec![endpoint],
        PoolMode::Priority,
        shutdown,
        ready,
        watch::channel(None).0,
    )
    .await
}

/// Run one protected adapter. Publish the initial health snapshot before
/// readiness, then replace it after each round. Readers should copy the
/// snapshot before awaiting another operation.
pub async fn run_pool(
    endpoints: Vec<Endpoint>,
    mode: PoolMode,
    shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    status: watch::Sender<Option<PoolStatus>>,
) -> Result<(), Error> {
    run_channels(
        endpoints.into_iter().map(Into::into).collect(),
        mode,
        shutdown,
        ready,
        status,
    )
    .await
}

/// Accept an ordered, potentially mixed pool. Readiness is contingent on
/// authenticated TCP and UDP over the installed adapter and a route recheck.
pub async fn run_channels(
    endpoints: Vec<ChannelEndpoint>,
    mode: PoolMode,
    shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    status: watch::Sender<Option<PoolStatus>>,
) -> Result<(), Error> {
    #[cfg(windows)]
    {
        validate_channels(&endpoints)?;
        windows::run(endpoints, mode, shutdown, ready, status).await
    }
    #[cfg(not(windows))]
    {
        drop((endpoints, mode, shutdown, ready, status));
        Err(Error::Unsupported)
    }
}
