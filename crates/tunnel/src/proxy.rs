//! Never give PingBalancer zero entries (direct fallback) or multiple
//! entries (third-party probes). Only this owner may replace the sole entry.
use crate::Error;
use shadowsocks_service::{
    config::ServerInstanceConfig,
    local::{
        context::ServiceContext,
        loadbalancing::{PingBalancer, PingBalancerBuilder},
    },
    shadowsocks::config::{Mode, ServerAddr, ServerSource},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};
use waymesh_link::Endpoint;

// One current source plus a spare per ten-second healthy round over the
// relay's 120-second exit pin. At most 78 sockets, held until teardown.
const SOURCES_PER_CHANNEL: usize = 13;
const VERIFY: Duration = Duration::from_secs(8);
// shadowsocks-service 1.25.0 dispatches queued UDP with a shared balancer.
// Allow its five-minute idle cache plus ten seconds for delayed dispatch.
// Recheck association.rs and DEFAULT_UDP_EXPIRY_DURATION on upgrades.
const QUARANTINE: Duration = Duration::from_secs(310);

fn server(endpoint: &Endpoint) -> Result<ServerInstanceConfig, Error> {
    let mut config = endpoint.server_config().map_err(|_| Error::Relay)?;
    config.set_mode(Mode::TcpAndUdp);
    config.set_source(ServerSource::Default);
    Ok(ServerInstanceConfig::with_server_config(config))
}

pub(crate) struct Proxy {
    endpoints: Vec<Endpoint>,
    balancer: PingBalancer,
}

pub(crate) trait Selector {
    async fn select(&self, index: usize, restart: bool) -> Result<(), Error>;
}

/// UdpAssociationManager caches by source SocketAddr, even across a server
/// replacement. Reserve the sources before any TUN traffic and never lend
/// a probe socket to another candidate (or back to the OS during a session).
pub(crate) struct Probes<T, P = Proxy> {
    proxy: P,
    sources: Vec<Bank<T>>,
}

struct Bank<T> {
    sockets: Vec<T>,
    cursor: Mutex<Cursor>,
}

#[derive(Default)]
struct Cursor {
    current: usize,
    failed: bool,
    blocked_until: [Option<Instant>; SOURCES_PER_CHANNEL],
}

impl Cursor {
    fn choices(&self, retry: bool) -> Option<(usize, Option<usize>)> {
        let now = Instant::now();
        let start = self.current + usize::from(retry || self.failed);
        let mut available = (start..start + SOURCES_PER_CHANNEL)
            .map(|i| i % SOURCES_PER_CHANNEL)
            .filter(|&i| self.blocked_until[i].is_none_or(|until| now >= until));
        let first = available.next()?;
        // After a complete failure use one fresh source for the full budget.
        // Otherwise a prolonged outage could consume two sources per round.
        let spare = if self.failed { None } else { available.next() };
        Some((first, spare))
    }
}

impl Proxy {
    pub async fn new(endpoints: &[Endpoint], index: usize) -> Result<Self, Error> {
        // The TUN may split a single request across several writes to the relay.
        let mut context = ServiceContext::new();
        let mut opts = context.connect_opts_ref().clone();
        opts.tcp.nodelay = true;
        context.set_connect_opts(opts);
        let mut builder = PingBalancerBuilder::new(Arc::new(context), Mode::TcpAndUdp);
        builder.add_server(server(&endpoints[index])?);
        let balancer = builder.build().await.map_err(|_| Error::Relay)?;
        Ok(Self {
            endpoints: endpoints.to_vec(),
            balancer,
        })
    }

    pub fn handle(&self) -> PingBalancer {
        self.balancer.clone()
    }

    pub async fn bind_probes<T>(
        self,
        bind: impl AsyncFnMut() -> io::Result<T>,
    ) -> Result<Probes<T>, Error> {
        Probes::bind(self.endpoints.len(), self, bind).await
    }
}

impl Selector for Proxy {
    async fn select(&self, index: usize, _: bool) -> Result<(), Error> {
        let endpoint = &self.endpoints[index];
        let balancer = &self.balancer;
        // The validated request is immutable and contains no duplicate pairs.
        let addr = ServerAddr::from(SocketAddr::from((endpoint.server, endpoint.port)));
        if balancer.best_tcp_server().server_config().addr() != &addr {
            // In 1.25.0 reset_servers retains other sources and builds a new
            // context before publishing it atomically to the TUN's clones.
            balancer
                .reset_servers(vec![server(endpoint)?], &[ServerSource::Default])
                .await
                .map_err(|_| Error::Relay)?;
        }
        Ok(())
    }
}

impl<T, P: Selector> Probes<T, P> {
    pub fn selector(&self) -> &P {
        &self.proxy
    }

    pub async fn bind(
        count: usize,
        proxy: P,
        mut bind: impl AsyncFnMut() -> io::Result<T>,
    ) -> Result<Self, Error> {
        let mut sources = Vec::with_capacity(count);
        for _ in 0..count {
            let mut sockets = Vec::with_capacity(SOURCES_PER_CHANNEL);
            for _ in 0..SOURCES_PER_CHANNEL {
                sockets.push(bind().await.map_err(|_| Error::Interface)?);
            }
            sources.push(Bank {
                sockets,
                cursor: Mutex::default(),
            });
        }
        Ok(Self { proxy, sources })
    }

    /// Keep a successful tuple. After a known outage skip the old association.
    /// A restart between healthy rounds can also leave only TUN UDP stale.
    /// Each attempt must authenticate both fresh challenges on this selection.
    pub async fn verify(
        &self,
        index: usize,
        retry: bool,
        mut echo: impl AsyncFnMut(&T) -> io::Result<()>,
    ) -> bool {
        let start = Instant::now();
        let deadline = start + VERIFY;
        let bank = &self.sources[index];
        // The supervisor runs sequentially. Never wait for a busy bank or
        // change the shared selection for an untestable candidate.
        let Ok(mut cursor) = bank.cursor.try_lock() else {
            return false;
        };
        let Some((first, spare)) = cursor.choices(retry) else {
            return false;
        };
        let Ok(Ok(())) =
            timeout_at(deadline, self.proxy.select(index, retry || cursor.failed)).await
        else {
            return false;
        };
        let first_until = if spare.is_some() {
            start + VERIFY / 2
        } else {
            deadline
        };
        for (source, until) in [(Some(first), first_until), (spare, deadline)] {
            let Some(current) = source else { break };
            if Instant::now() >= until {
                continue;
            }
            cursor.current = current;
            cursor.failed = true;
            // A pending datagram can bind this source to the next server
            // after a switch. Mark it before awaiting, including cancellation.
            // With a single server a cross-channel association is impossible.
            if self.sources.len() > 1 {
                cursor.blocked_until[current] = Some(until + QUARANTINE);
            }
            // Tokio may poll a ready future even after its timer expires.
            if matches!(
                timeout_at(until, echo(&bank.sockets[current])).await,
                Ok(Ok(()))
            ) && Instant::now() < until
            {
                cursor.failed = false;
                cursor.blocked_until[current] = None;
                return true;
            }
            if self.sources.len() > 1 {
                // A suspended worker may resume well after the deadline.
                cursor.blocked_until[current] = Some(Instant::now() + QUARANTINE);
            }
        }
        false
    }
}

#[cfg(test)]
mod tests;
