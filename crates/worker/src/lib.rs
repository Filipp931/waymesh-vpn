//! One explicit Windows elevation per tunnel. No installed service.

use std::process::ExitCode;
use tokio::sync::{oneshot, watch};
use waymesh_engine::ChannelEndpoint;
use waymesh_link::Endpoint;
use waymesh_tunnel::{PoolMode, PoolStatus};

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod protocol;
#[cfg(all(windows, target_arch = "x86_64"))]
mod win;

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("the packaged Windows x64 tunnel worker is unavailable")]
    Unavailable,
    #[error("Windows elevation was cancelled or failed")]
    Consent,
    #[error("the local tunnel worker could not be verified")]
    Identity,
    #[error("the protected Wintun driver is missing or invalid")]
    Driver,
    #[error("another tunnel, route overlap or unsupported uplink detected")]
    Conflict,
    #[error("the tunnel interface could not be configured")]
    Interface,
    #[error("the physical gateway or VPN routes are unavailable")]
    Routing,
    #[error("temporary traffic filters are unavailable")]
    Filtering,
    #[error("the relay did not authenticate both TCP and UDP")]
    Relay,
    #[error(
        "cannot stage the tunnel worker. Check for an existing Program Files\\Waymesh directory"
    )]
    Install,
    #[error("the tunnel worker connection failed")]
    Pipe,
    #[error("the tunnel did not start or stopped unexpectedly")]
    Tunnel,
    #[error("tunnel cleanup could not be confirmed")]
    Cleanup,
}

// A failed setup may still own files. If rollback fails its error takes
// precedence so the operator knows to inspect the protected directory.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn prepare<T>(
    mut stage: T,
    setup: impl FnOnce(&mut T) -> Result<(), Error>,
    cleanup: impl FnOnce(&mut T) -> Result<(), Error>,
) -> Result<T, Error> {
    if let Err(error) = setup(&mut stage) {
        cleanup(&mut stage)?;
        return Err(error);
    }
    Ok(stage)
}

#[cfg(test)]
#[test]
fn failed_preparation_reports_rollback_outcome_once() {
    for completed in 0..=2 {
        for failed in [false, true] {
            let mut attempts = 0;
            let result = prepare(
                0,
                |stage| {
                    *stage = completed;
                    Err(Error::Install)
                },
                |stage| {
                    attempts += 1;
                    assert_eq!(*stage, completed);
                    if failed { Err(Error::Cleanup) } else { Ok(()) }
                },
            );
            assert_eq!(attempts, 1);
            assert_eq!(
                result,
                Err(if failed {
                    Error::Cleanup
                } else {
                    Error::Install
                })
            );
        }
    }
    assert_eq!(prepare(0, |_| Ok(()), |_| unreachable!()), Ok(0));
}

pub fn available() -> bool {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        win::available()
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        false
    }
}

/// Call before parsing console arguments, installing logging or starting Tokio.
pub fn worker_main_or_none() -> Option<ExitCode> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        win::dispatch()
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        None
    }
}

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

/// One consent, one worker and one adapter for the complete ordered list.
/// The first health snapshot precedes readiness. Await exit after cancellation.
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

/// The complete immutable pool follows both authenticated IPC hops. No
/// subsequent switch can add a relay or change transport permissions.
pub async fn run_channels(
    endpoints: Vec<ChannelEndpoint>,
    mode: PoolMode,
    shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    status: watch::Sender<Option<PoolStatus>>,
) -> Result<(), Error> {
    waymesh_tunnel::validate_channels(&endpoints).map_err(|_| Error::Conflict)?;
    #[cfg(all(windows, target_arch = "x86_64"))]
    if available() {
        return win::launch(
            protocol::Request { endpoints, mode },
            shutdown,
            ready,
            status,
        )
        .await;
    }
    drop((endpoints, mode, shutdown, ready, status));
    Err(Error::Unavailable)
}
