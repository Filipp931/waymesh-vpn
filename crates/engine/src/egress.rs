//! The sole application outbound on a relay. Never give untrusted targets to a DNS
//! resolver. Check later XUDP targets as strictly as the initial one.
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use sail::embed::{
    self, Address, DatagramRecv, DatagramSend, Datagrams, HostOutbound, HostStream, SessionInfo,
    Via,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
    time::timeout,
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, public_ipv4};

pub(crate) const MAX_TARGETS: usize = 128;
const CONNECT: Duration = Duration::from_secs(10);
type Task<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    /// Allow a single fixed-size echo at the synthetic probe destination.
    ProbesOnly,
    /// In addition to probes, allow public off-host IPv4 addresses on Linux.
    Relay,
    #[cfg(test)]
    Fixture(SocketAddr, Option<SocketAddr>),
}

pub(crate) struct Gate {
    policy: Egress,
    peer: Option<(String, Ipv4Addr)>,
}

impl Gate {
    fn authenticated(&self, session: &SessionInfo) -> io::Result<SocketAddr> {
        let matches = match &self.peer {
            None => session.user.as_deref() == Some("device"),
            Some((key, ip)) => {
                session.inbound_type == "wireguard"
                    && session.user.as_deref() == Some(key.as_str())
                    && session.source.ip() == *ip
            }
        };
        if session.inbound_tag != "in" || !matches {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.policy.destination(&session.destination)
    }
}

impl Egress {
    pub(crate) fn device(self) -> Gate {
        Gate {
            policy: self,
            peer: None,
        }
    }

    pub(crate) fn wireguard(self, key: String, ip: Ipv4Addr) -> Gate {
        Gate {
            policy: self,
            peer: Some((key, ip)),
        }
    }

    fn allows(self, addr: SocketAddr) -> bool {
        #[cfg(test)]
        if matches!(self, Self::Fixture(..)) {
            return self
                .fixture_targets()
                .any(|target| addr == tests::alias(target));
        }
        self == Self::Relay && allows_public(addr)
    }

    fn destination(self, destination: &Address) -> io::Result<SocketAddr> {
        match destination {
            Address::Ip(addr) if *addr == PROBE_ADDR || self.allows(*addr) => Ok(*addr),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
}

/// Public, off-host IPv4 only. Deny missing interface data and non-Linux hosts.
pub fn allows_public(addr: SocketAddr) -> bool {
    let SocketAddr::V4(v4) = addr else {
        return false;
    };
    v4.port() != 0 && public_ipv4(*v4.ip()) && off_host(*v4.ip())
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

impl HostOutbound for Gate {
    fn stream<'a>(&'a self, session: &'a SessionInfo, _: &'a Via) -> Task<'a, HostStream> {
        Box::pin(async move {
            let addr = self.authenticated(session)?;
            if addr == PROBE_ADDR {
                let (stream, mut responder) = tokio::io::duplex(PROBE_LEN);
                let wait = self.policy == Egress::ProbesOnly;
                embed::spawn("waymesh TCP probe", async move {
                    let _ = timeout(CONNECT, async {
                        let mut nonce = [0; PROBE_LEN];
                        responder.read_exact(&mut nonce).await?;
                        responder.write_all(&nonce).await?;
                        if wait {
                            let _ = responder.read(&mut [0]).await;
                        }
                        Ok::<_, io::Error>(())
                    })
                    .await;
                });
                return Ok(HostStream::new(stream));
            }
            #[cfg(test)]
            let addr = self.policy.fixture_socket(addr);
            let stream = timeout(CONNECT, TcpStream::connect(addr)).await??;
            stream.set_nodelay(true)?;
            Ok(HostStream::new(stream))
        })
    }

    fn datagrams<'a>(&'a self, session: &'a SessionInfo, _: &'a Via) -> Task<'a, Datagrams> {
        Box::pin(async move {
            if self.authenticated(session)? == PROBE_ADDR {
                let (tx, rx) = mpsc::channel(1);
                return Ok(Datagrams {
                    recv: Box::new(ProbeReceiver(rx)),
                    send: Box::new(ProbeSender(tx)),
                });
            }
            let relay = UdpRelay {
                socket: Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?),
                targets: Arc::new(Mutex::new(HashSet::new())),
                policy: self.policy,
            };
            Ok(Datagrams {
                recv: Box::new(relay.clone()),
                send: Box::new(relay),
            })
        })
    }
}

struct ProbeSender(mpsc::Sender<[u8; PROBE_LEN]>);
struct ProbeReceiver(mpsc::Receiver<[u8; PROBE_LEN]>);

impl DatagramSend for ProbeSender {
    fn send_to<'a>(&'a mut self, data: &'a [u8], address: &'a Address) -> Task<'a, ()> {
        Box::pin(async move {
            if address != &Address::Ip(PROBE_ADDR) || data.len() != PROBE_LEN {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let nonce = data.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
            self.0
                .try_send(nonce)
                .map_err(|_| io::ErrorKind::WouldBlock.into())
        })
    }
}

impl DatagramRecv for ProbeReceiver {
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> Task<'a, (usize, Address)> {
        Box::pin(async move {
            let reply = self.0.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            buf.get_mut(..PROBE_LEN)
                .ok_or(io::ErrorKind::InvalidInput)?
                .copy_from_slice(&reply);
            Ok((PROBE_LEN, Address::Ip(PROBE_ADDR)))
        })
    }
}

#[derive(Clone)]
struct UdpRelay {
    socket: Arc<UdpSocket>,
    targets: Arc<Mutex<HashSet<SocketAddr>>>,
    policy: Egress,
}

impl DatagramSend for UdpRelay {
    fn send_to<'a>(&'a mut self, data: &'a [u8], address: &'a Address) -> Task<'a, ()> {
        Box::pin(async move {
            let Address::Ip(addr) = address else {
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            let mut targets = self.targets.lock().await;
            if !self.policy.allows(*addr)
                || (!targets.contains(addr) && targets.len() >= MAX_TARGETS)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let target = *addr;
            #[cfg(test)]
            let target = self.policy.fixture_socket(target);
            self.socket.send_to(data, target).await?;
            targets.insert(*addr);
            Ok(())
        })
    }
}

impl DatagramRecv for UdpRelay {
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> Task<'a, (usize, Address)> {
        Box::pin(async move {
            loop {
                let (size, source) = self.socket.recv_from(buf).await?;
                #[cfg(test)]
                let source = if self.policy.fixture_targets().any(|target| target == source) {
                    tests::alias(source)
                } else {
                    source
                };
                if self.targets.lock().await.contains(&source) {
                    return Ok((size, Address::Ip(source)));
                }
            }
        })
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
