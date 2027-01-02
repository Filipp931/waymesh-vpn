use crate::{Error, validate_channels};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};
use waymesh_engine::{ChannelEndpoint, Transport};
use waymesh_link::desktop::LOCAL;
pub(crate) use waymesh_link::desktop::{DNS, TUN_IP};

pub(crate) const LEASE: u32 = 60;

/// Block all protocols except TCP and UDP on each relay address.
pub(crate) const BLOCK_PROTOCOLS: [(u8, u8); 3] = [(0, 5), (7, 16), (18, 255)];

/// Single-relay comparison used by the split preview fixture.
#[cfg(test)]
pub(crate) fn protected_ranges(server: Ipv4Addr) -> Vec<(u32, u32)> {
    public_ranges(std::iter::once(server))
}

/// Partition public IPv4 around the exact, sorted relay addresses.
fn public_ranges(relays: impl Iterator<Item = Ipv4Addr> + Clone) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    for pair in LOCAL.windows(2) {
        let mut start = pair[0].1 + 1;
        let end = pair[1].0 - 1;
        for relay in relays.clone().map(u32::from) {
            if (start..=end).contains(&relay) {
                if start < relay {
                    ranges.push((start, relay - 1));
                }
                start = relay + 1;
            }
        }
        if start <= end {
            ranges.push((start, end));
        }
    }
    ranges
}

/// Disjoint inclusive gaps in one host's sorted port set. A wider cursor
/// represents the end sentinel after port 65535 without wrapping.
pub(crate) fn blocked_ports(ports: &BTreeSet<u16>) -> Vec<(u16, u16)> {
    let mut result = Vec::new();
    let mut start = 0u32;
    for &port in ports {
        if start < u32::from(port) {
            result.push((start as u16, port - 1));
        }
        start = u32::from(port) + 1;
    }
    if let Ok(start) = u16::try_from(start) {
        result.push((start, u16::MAX));
    }
    result
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Route {
    pub network: Ipv4Addr,
    pub bits: u8,
    pub luid: u64,
    pub via: Ipv4Addr,
}

pub(crate) struct Plan {
    pub uplink: Route,
    pub relays: BTreeMap<Ipv4Addr, RelayPorts>,
}

#[derive(Default, Debug, Eq, PartialEq)]
pub(crate) struct RelayPorts {
    tcp: BTreeSet<u16>,
    udp: BTreeSet<u16>,
}

impl RelayPorts {
    pub fn blocked(&self) -> impl Iterator<Item = (u8, u16, u16)> {
        [(6, &self.tcp), (17, &self.udp)]
            .into_iter()
            .flat_map(|(protocol, ports)| {
                blocked_ports(ports)
                    .into_iter()
                    .map(move |(low, high)| (protocol, low, high))
            })
    }
}

impl Plan {
    pub fn survey(
        endpoints: &[ChannelEndpoint],
        routes: &[Route],
        physical: bool,
    ) -> Result<Self, Error> {
        validate_channels(endpoints)?;
        let uplink = Self::default_route(routes, physical)?;
        let mut relays = BTreeMap::<_, RelayPorts>::new();
        for endpoint in endpoints {
            let std::net::SocketAddr::V4(addr) = endpoint.address() else {
                return Err(Error::Conflict);
            };
            if *addr.ip() == uplink.via {
                return Err(Error::Conflict);
            }
            let ports = relays.entry(*addr.ip()).or_default();
            // Inner TCP and UDP echoes do not imply two physical sockets.
            match endpoint {
                ChannelEndpoint::Shadowsocks(_) => {
                    ports.tcp.insert(addr.port());
                    ports.udp.insert(addr.port());
                }
                ChannelEndpoint::Vless(client) => {
                    let allowed = match client.protocol.transport() {
                        Transport::Tcp => &mut ports.tcp,
                        Transport::Udp => &mut ports.udp,
                    };
                    allowed.insert(addr.port());
                }
            }
        }
        Ok(Self { uplink, relays })
    }

    pub fn default_route(routes: &[Route], physical: bool) -> Result<Route, Error> {
        if !physical {
            return Err(Error::Conflict);
        }
        let mut default = None;
        for &route in routes {
            if route.bits == 0 {
                if default.replace(route).is_some() || route.luid == 0 || route.via.is_unspecified()
                {
                    return Err(Error::Conflict);
                }
                continue;
            }
            if route.bits > 32 {
                return Err(Error::Conflict);
            }
            let low = u32::from(route.network);
            let high = low | !(u32::MAX << (32 - route.bits));
            // Reject split defaults, foreign public exceptions and pre-existing
            // host routes, even if they happen to have our intended next hop.
            if !LOCAL
                .iter()
                .any(|&(first, last)| first <= low && high <= last)
            {
                return Err(Error::Conflict);
            }
        }
        default.ok_or(Error::Conflict)
    }

    pub fn protected_ranges(&self) -> Vec<(u32, u32)> {
        public_ranges(self.relays.keys().copied())
    }

    fn changes(&self, tun: u64) -> impl Iterator<Item = Route> {
        let lower = Route {
            network: Ipv4Addr::UNSPECIFIED,
            bits: 1,
            luid: tun,
            via: Ipv4Addr::UNSPECIFIED,
        };
        self.relays
            .keys()
            .map(|&network| Route {
                network,
                bits: 32,
                ..self.uplink
            })
            .chain([
                lower,
                Route {
                    network: Ipv4Addr::new(128, 0, 0, 0),
                    ..lower
                },
            ])
    }
}

pub(crate) trait Network {
    fn protect(&mut self, tun: u64, plan: &Plan) -> Result<(), Error>;
    fn configure_adapter(&mut self, tun: u64, dns: Ipv4Addr) -> Result<(), Error>;
    fn insert(&mut self, route: Route, seconds: u32) -> Result<(), Error>;
    fn verify(&mut self, routes: &[Route]) -> Result<(), Error>;
    fn refresh_owned(&mut self, route: Route, seconds: u32) -> Result<(), Error>;
    fn remove_owned(&mut self, route: Route) -> Result<(), Error>;
    fn unprotect(&mut self) -> Result<(), Error>;
}

pub(crate) struct Session<N: Network> {
    network: N,
    owned: Vec<Route>,
    protected: bool,
}

impl<N: Network> Session<N> {
    pub fn arm(network: N, plan: Plan, tun: u64) -> Result<Self, Error> {
        if tun == 0 || tun == plan.uplink.luid {
            return Err(Error::Conflict);
        }
        let mut session = Self {
            network,
            owned: Vec::with_capacity(plan.relays.len() + 2),
            protected: false,
        };
        session.network.protect(tun, &plan)?;
        session.protected = true;
        let result = (|| {
            // The adapter and its DNS settings belong to the enclosing TUN handle.
            session.network.configure_adapter(tun, DNS)?;
            for route in plan.changes(tun) {
                session.network.insert(route, LEASE)?;
                session.owned.push(route);
            }
            session.network.verify(&session.owned)
        })();
        if let Err(error) = result {
            session.close()?;
            return Err(error);
        }
        Ok(session)
    }

    pub fn maintain(&mut self) -> Result<(), Error> {
        self.network.verify(&self.owned)?;
        for &route in &self.owned {
            self.network.refresh_owned(route, LEASE)?;
        }
        Ok(())
    }

    pub fn close(&mut self) -> Result<(), Error> {
        let mut failed = false;
        while let Some(route) = self.owned.pop() {
            failed |= self.network.remove_owned(route).is_err();
        }
        if self.protected {
            failed |= self.network.unprotect().is_err();
            self.protected = false;
        }
        if failed { Err(Error::Cleanup) } else { Ok(()) }
    }
}

impl<N: Network> Drop for Session<N> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests;
