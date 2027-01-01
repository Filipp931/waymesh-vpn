use std::net::{Ipv4Addr, SocketAddr};

#[derive(Default, Clone, Copy)]
pub struct Egress {
    #[cfg(test)]
    pub fixture: Option<SocketAddr>,
}

impl Egress {
    pub fn allows(self, addr: SocketAddr) -> bool {
        #[cfg(test)]
        if let Some(fixture) = self.fixture {
            return fixture.ip().is_loopback() && addr == fixture;
        }
        let SocketAddr::V4(addr) = addr else {
            return false;
        };
        addr.port() != 0 && public(*addr.ip()) && off_host(*addr.ip())
    }
}

// Exclude the full IANA IPv4 special-purpose registry, multicast and the
// Azure platform virtual address. Do not rely on is_private alone.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 175, 48, _]
            | [198, 18..=19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [168, 63, 129, 16]
    )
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
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.1.1",
        ] {
            assert!(public(ip.parse().unwrap()), "{ip}");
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
