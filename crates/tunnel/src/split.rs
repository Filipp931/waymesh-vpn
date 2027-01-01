//! Read-only policy preview. Nothing here opens a socket, edits a route or
//! grants a WFP exception. The running Windows tunnel still uses full mode.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use waymesh_geo::GeoRu;
use waymesh_link::desktop;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Tunnel,
    /// Eligible for the proposed exception only, never a socket capability.
    RuDirect,
    /// Preserve the existing local policy. Reachability depends on OS routes.
    Local,
    Blocked,
    /// The relay IP remains reserved for its separately guarded endpoint.
    RelayOnly,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::RuDirect => "ru_direct",
            Self::Local => "local",
            Self::Blocked => "blocked",
            Self::RelayOnly => "relay_only",
        }
    }
}

/// One evaluation uses exactly the borrowed snapshot. A background refresh
/// cannot silently replace it. Use a new preview to evaluate another version.
pub struct Preview<'a> {
    approved: Option<&'a GeoRu>,
    relay: Option<Ipv4Addr>,
    control: Vec<Ipv4Addr>,
}

impl<'a> Preview<'a> {
    /// Pass None for full tunnel. The caller supplies its trusted snapshot
    /// only on explicit preview, plus any selected relay and other protected
    /// service addresses (including known HTTPS resolvers). No DNS is issued.
    pub fn new(approved: Option<&'a GeoRu>, relay: Option<Ipv4Addr>, control: &[Ipv4Addr]) -> Self {
        let mut control = control.to_vec();
        control.sort_unstable();
        control.dedup();
        Self {
            approved,
            relay,
            control,
        }
    }

    /// Classify a numeric destination at the supplied UNIX time in seconds.
    /// This cannot identify DNS inside ordinary HTTPS by port or IP alone.
    pub fn classify(&self, destination: SocketAddr, transport: Transport, now: u64) -> Decision {
        let port = destination.port();
        if port == 0 {
            return Decision::Blocked;
        }
        let ip = match destination.ip() {
            IpAddr::V6(ip) => {
                let local = ip.is_loopback()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local()
                    || ip.is_multicast();
                return if local && port != 53 {
                    Decision::Local
                } else {
                    Decision::Blocked
                };
            }
            IpAddr::V4(ip) => ip,
        };
        // Share Windows' address exclusions (resolver, probe, TUN subnet,
        // LAN) so no protected address can become a public exception.
        if !desktop::supports_server(ip) {
            let host = u32::from(ip);
            if !desktop::LOCAL
                .iter()
                .any(|&(first, last)| (first..=last).contains(&host))
            {
                return Decision::Tunnel;
            }
            return if port == 53 {
                Decision::Blocked
            } else {
                Decision::Local
            };
        }
        if self.relay == Some(ip) {
            return Decision::RelayOnly;
        }
        // Port 53 is guarded by WFP today. Also reserve encrypted DNS,
        // name resolution ports and legacy UDP resolver ports in the preview.
        if matches!(port, 53 | 853 | 5353 | 5355)
            || (transport == Transport::Udp && matches!(port, 784 | 8853))
            || self.control.binary_search(&ip).is_ok()
        {
            return Decision::Tunnel;
        }
        // GeoRu also excludes special-use ranges. Expiry is checked at each
        // decision, including for previously captured snapshots.
        match self.approved {
            Some(geo) if geo.is_fresh(now) && geo.contains(ip) => Decision::RuDirect,
            _ => Decision::Tunnel,
        }
    }
}

#[cfg(test)]
mod tests;
