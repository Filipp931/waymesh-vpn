//! One Windows TUN adapter and its network changes, scoped to a worker.

use tokio::sync::oneshot;
use waymesh_link::Endpoint;

#[cfg(any(test, windows))]
mod plan;
#[cfg(windows)]
mod windows;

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
    #[cfg(windows)]
    {
        windows::run(endpoint, shutdown, ready).await
    }
    #[cfg(not(windows))]
    {
        drop((endpoint, shutdown, ready));
        Err(Error::Unsupported)
    }
}
