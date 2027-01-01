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
use std::{io, net::SocketAddr, sync::Arc};
use waymesh_link::Endpoint;

fn server(endpoint: &Endpoint) -> Result<ServerInstanceConfig, Error> {
    let mut config = endpoint.server_config().map_err(|_| Error::Relay)?;
    config.set_mode(Mode::TcpAndUdp);
    config.set_source(ServerSource::Default);
    Ok(ServerInstanceConfig::with_server_config(config))
}

pub(crate) struct Proxy<'a> {
    endpoints: &'a [Endpoint],
    balancer: PingBalancer,
}

/// UdpAssociationManager caches by source SocketAddr, even across a server
/// replacement. Reserve the sources before any TUN traffic and never lend
/// a probe socket to another candidate (or back to the OS during a session).
pub(crate) struct Probes<'a, T> {
    proxy: Proxy<'a>,
    sources: Vec<T>,
}

impl<'a> Proxy<'a> {
    pub async fn new(endpoints: &'a [Endpoint], index: usize) -> Result<Self, Error> {
        // The TUN may split a single request across several writes to the relay.
        let mut context = ServiceContext::new();
        let mut opts = context.connect_opts_ref().clone();
        opts.tcp.nodelay = true;
        context.set_connect_opts(opts);
        let mut builder = PingBalancerBuilder::new(Arc::new(context), Mode::TcpAndUdp);
        builder.add_server(server(&endpoints[index])?);
        let balancer = builder.build().await.map_err(|_| Error::Relay)?;
        Ok(Self {
            endpoints,
            balancer,
        })
    }

    pub fn handle(&self) -> PingBalancer {
        self.balancer.clone()
    }

    pub async fn bind_probes<T>(
        self,
        mut bind: impl AsyncFnMut() -> io::Result<T>,
    ) -> Result<Probes<'a, T>, Error> {
        let mut sources = Vec::with_capacity(self.endpoints.len());
        for _ in self.endpoints {
            sources.push(bind().await.map_err(|_| Error::Interface)?);
        }
        Ok(Probes {
            proxy: self,
            sources,
        })
    }
}

impl<T> Probes<'_, T> {
    pub async fn select(&self, index: usize) -> Result<&T, Error> {
        let endpoint = &self.proxy.endpoints[index];
        let balancer = &self.proxy.balancer;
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
        Ok(&self.sources[index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use waymesh_link::Method;

    #[tokio::test]
    async fn partial_probe_reservation_releases_all_earlier_sockets() {
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let endpoints = [
            Endpoint::generate(ip, 4000).unwrap(),
            Endpoint::generate(ip, 4001).unwrap(),
        ];
        let proxy = Proxy::new(&endpoints, 0).await.unwrap();
        let source = Arc::new(());
        let failed = proxy
            .bind_probes(async || {
                if Arc::strong_count(&source) > 1 {
                    return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
                }
                Ok(source.clone())
            })
            .await;
        assert!(matches!(failed, Err(Error::Interface)));
        assert_eq!(Arc::strong_count(&source), 1);
    }

    #[tokio::test]
    async fn both_tun_handles_switch_together_and_existing_references_survive() {
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let endpoints = [
            Endpoint::generate(ip, 4000).unwrap(),
            Endpoint::generate_with_method(ip, 4001, Method::Aes128Gcm).unwrap(),
            Endpoint::generate(Ipv4Addr::new(203, 0, 113, 10), 4000).unwrap(),
        ];
        let proxy = Proxy::new(&endpoints, 0).await.unwrap();
        let tcp = proxy.handle();
        let udp = tcp.clone();
        let previous = tcp.best_tcp_server();
        let mut next = 0;
        let probes = proxy
            .bind_probes(async || {
                next += 1;
                Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 50000 + next)))
            })
            .await
            .unwrap();
        let mut associations = std::collections::HashMap::new();
        for index in [0, 1, 0, 2, 1, 1, 0] {
            let source = *probes.select(index).await.unwrap();
            // Model the dependency's source-only cache. The first server
            // remains pinned to this tuple when another channel is selected.
            let cached = associations
                .entry(source)
                .or_insert_with(|| udp.best_udp_server());
            let expected = endpoints[index].server_config().unwrap();
            assert!(!tcp.is_empty());
            assert_eq!(udp.servers().count(), 1);
            for handle in [tcp.best_tcp_server(), udp.best_udp_server(), cached.clone()] {
                assert!(handle.connect_opts_ref().tcp.nodelay);
                let actual = handle.server_config();
                assert!(actual.addr() == expected.addr());
                assert!(actual.key() == expected.key());
                assert_eq!(actual.method(), expected.method());
                assert_eq!(actual.source(), ServerSource::Default);
                assert!(actual.mode().enable_tcp() && actual.mode().enable_udp());
            }
            assert!(previous.server_config().key() == endpoints[0].server_config().unwrap().key());
        }
        assert_eq!(associations.len(), endpoints.len());
    }
}
