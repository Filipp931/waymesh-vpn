use crate::Error;
use std::net::Ipv4Addr;
pub(crate) use waymesh_link::desktop::{DNS, TUN_IP};
use waymesh_link::desktop::{LOCAL, supports_server};

pub(crate) const LEASE: u32 = 60;

/// All addresses requiring the TUN except the single relay IP.
pub(crate) fn protected_ranges(server: Ipv4Addr) -> Vec<(u32, u32)> {
    let mut result = Vec::new();
    let relay = u32::from(server);
    for pair in LOCAL.windows(2) {
        let start = pair[0].1 + 1;
        let end = pair[1].0 - 1;
        if (start..=end).contains(&relay) {
            if relay > start {
                result.push((start, relay - 1));
            }
            if relay < end {
                result.push((relay + 1, end));
            }
        } else {
            result.push((start, end));
        }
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

#[derive(Clone, Copy)]
pub(crate) struct Plan {
    pub relay: Route,
}

impl Plan {
    pub fn survey(server: Ipv4Addr, routes: &[Route], physical: bool) -> Result<Self, Error> {
        if !physical || !supports_server(server) {
            return Err(Error::Conflict);
        }
        let mut default = None;
        for &route in routes {
            if route.bits == 0 {
                if default.replace(route).is_some()
                    || route.luid == 0
                    || route.via.is_unspecified()
                    || route.via == server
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
        let default = default.ok_or(Error::Conflict)?;
        Ok(Self {
            relay: Route {
                network: server,
                bits: 32,
                ..default
            },
        })
    }

    fn changes(self, tun: u64) -> [Route; 3] {
        let lower = Route {
            network: Ipv4Addr::UNSPECIFIED,
            bits: 1,
            luid: tun,
            via: Ipv4Addr::UNSPECIFIED,
        };
        [
            self.relay,
            lower,
            Route {
                network: Ipv4Addr::new(128, 0, 0, 0),
                ..lower
            },
        ]
    }
}

pub(crate) trait Network {
    fn protect(&mut self, tun: u64, relay: Route) -> Result<(), Error>;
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
        if tun == 0 || tun == plan.relay.luid {
            return Err(Error::Conflict);
        }
        let mut session = Self {
            network,
            owned: Vec::with_capacity(3),
            protected: false,
        };
        session.network.protect(tun, plan.relay)?;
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
