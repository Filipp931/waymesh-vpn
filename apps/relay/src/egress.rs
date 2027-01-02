use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use shadowsocks::{
    ServerAddr, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
};
use waymesh_link::{RelayRole, public_ipv4};

// Only an exit handles this internal destination. Both directions carry a
// versioned address inside the second authenticated Shadowsocks stream.
pub const EXIT_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 2));
pub const HEADER_LEN: usize = 7;

pub enum Frame {
    Request = 1,
    Reply = 0x81,
}

impl Frame {
    pub fn header(self, addr: SocketAddr) -> io::Result<[u8; HEADER_LEN]> {
        let SocketAddr::V4(target) = addr else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        if addr == EXIT_ADDR || addr.port() == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let [a, b, c, d] = target.ip().octets();
        let [hi, lo] = target.port().to_be_bytes();
        Ok([self as u8, a, b, c, d, hi, lo])
    }

    pub fn address(self, header: &[u8]) -> io::Result<SocketAddr> {
        let &[kind, a, b, c, d, hi, lo] = header else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let addr = SocketAddr::from(([a, b, c, d], u16::from_be_bytes([hi, lo])));
        if kind != self as u8 || addr == EXIT_ADDR || addr.port() == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(addr)
    }
}

pub struct Route {
    pub role: RelayRole,
    pub policy: Egress,
    pub client: SharedContext,
    pub probe_only: bool,
}

impl Route {
    pub fn new(role: RelayRole, policy: Egress) -> Arc<Self> {
        Arc::new(Self {
            role,
            policy,
            client: Context::new_shared(ServerType::Local),
            probe_only: false,
        })
    }

    pub fn probes() -> Arc<Self> {
        Arc::new(Self {
            role: RelayRole::Direct,
            policy: Egress::default(),
            client: Context::new_shared(ServerType::Local),
            probe_only: true,
        })
    }

    pub fn accepts(&self, peer: SocketAddr) -> bool {
        match self.role {
            RelayRole::Exit { source } => peer.ip() == source,
            _ => true,
        }
    }

    // Recheck local addresses before opening each new connection or association.
    // Only the two terminal roles may open a socket to the destination.
    pub fn upstream(&self) -> io::Result<Option<&ServerConfig>> {
        match &self.role {
            RelayRole::Entry { upstream } => match upstream.addr() {
                ServerAddr::SocketAddr(addr) if self.policy.allows_upstream(*addr) => {
                    Ok(Some(upstream))
                }
                _ => Err(io::ErrorKind::PermissionDenied.into()),
            },
            RelayRole::Direct | RelayRole::Exit { .. } => Ok(None),
        }
    }
}

#[derive(Default, Clone, Copy)]
pub struct Egress {
    #[cfg(test)]
    pub fixture: Option<SocketAddr>,
    #[cfg(test)]
    pub upstream: Option<SocketAddr>,
}

impl Egress {
    fn allows_upstream(self, addr: SocketAddr) -> bool {
        #[cfg(test)]
        if let Some(fixture) = self.upstream {
            return fixture.ip().is_loopback() && addr == fixture;
        }
        self.allows(addr)
    }

    pub fn allows(self, addr: SocketAddr) -> bool {
        #[cfg(test)]
        if let Some(fixture) = self.fixture {
            return fixture.ip().is_loopback() && addr == fixture;
        }
        let SocketAddr::V4(addr) = addr else {
            return false;
        };
        addr.port() != 0 && public_ipv4(*addr.ip()) && off_host(*addr.ip())
    }
}

#[cfg(target_os = "linux")]
fn off_host(ip: Ipv4Addr) -> bool {
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        return false;
    };
    let mut have_addresses = false;
    for interface in interfaces {
        for addr in [
            interface.address,
            interface.broadcast,
            interface.destination,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(v4) = addr.as_sockaddr_in() {
                if v4.ip() == ip {
                    return false;
                }
                have_addresses = true;
            }
        }
    }
    have_addresses
}

#[cfg(not(target_os = "linux"))]
fn off_host(_: Ipv4Addr) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_v4_only() {
        for ip in [
            "0.0.0.0",
            "10.1.1.1",
            "127.1.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.9",
            "192.0.2.1",
            "192.31.196.8",
            "192.52.193.9",
            "192.88.99.2",
            "192.175.48.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.1.2.3",
            "240.0.0.1",
            "255.255.255.255",
            "168.63.129.16",
        ] {
            assert!(!public_ipv4(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.1.1",
        ] {
            assert!(public_ipv4(ip.parse().unwrap()), "{ip}");
        }
        for addr in [
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[2606:4700::1111]:53",
            "1.1.1.1:0",
        ] {
            assert!(!Egress::default().allows(addr.parse().unwrap()));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn excludes_interface_addresses() {
        assert!(!off_host(Ipv4Addr::LOCALHOST));
        assert!(off_host("192.0.2.9".parse().unwrap()));
    }
}
