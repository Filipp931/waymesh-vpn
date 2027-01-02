use std::{
    collections::{HashMap, HashSet},
    future::pending,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use shadowsocks::{
    ProxySocket,
    relay::{
        socks5::Address,
        udprelay::{
            MAXIMUM_UDP_PAYLOAD_SIZE, options::UdpSocketControlData, proxy_socket::ProxySocketError,
        },
    },
};
use shadowsocks_service::net::packet_window::PacketWindowFilter;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep_until},
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, RelayRole};

use crate::{
    Route,
    egress::{EXIT_ADDR, Frame, HEADER_LEN},
};

pub type Listener = ProxySocket<shadowsocks::net::UdpSocket>;
const MAX_SESSIONS: usize = 512;
const MAX_TARGETS: usize = 128;
// IPv4 UDP maximum less the largest supported single-user SS2022 response
// overhead (82 bytes including a 24-byte nonce) and the A-B address header.
const MAX_BODY: usize = 65_507 - 82 - HEADER_LEN;

impl Frame {
    fn datagram(self, addr: SocketAddr, body: &[u8]) -> io::Result<Vec<u8>> {
        if body.len() > MAX_BODY {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut data = Vec::with_capacity(HEADER_LEN + body.len());
        data.extend_from_slice(&self.header(addr)?);
        data.extend_from_slice(body);
        Ok(data)
    }

    fn decode(self, outer: SocketAddr, data: &[u8]) -> Option<(SocketAddr, &[u8])> {
        if outer != EXIT_ADDR || data.len() > MAX_BODY + HEADER_LEN {
            return None;
        }
        let (header, body) = data.split_at_checked(HEADER_LEN)?;
        Some((self.address(header).ok()?, body))
    }
}
// Longer than twice the protocol's 30 second timestamp tolerance.
const IDLE: Duration = Duration::from_secs(120);

struct Packet {
    peer: SocketAddr,
    target: SocketAddr,
    id: u64,
    body: Vec<u8>,
}

pub async fn run(listener: Listener, route: Arc<Route>) -> io::Result<()> {
    let listener = Arc::new(listener);
    let mut sessions: HashMap<u64, mpsc::Sender<Packet>> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut buf = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    loop {
        tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                let id = done?;
                if sessions.get(&id).is_some_and(mpsc::Sender::is_closed) {
                    sessions.remove(&id);
                }
            }
            result = listener.recv_from_with_ctrl(&mut buf) => {
                let (n, peer, target, control) = match result {
                    Ok((n, peer, Address::SocketAddress(target), _, Some(control)))
                        if route.accepts(peer) => (n, peer, target, control),
                    Err(ProxySocketError::IoError(err)) => return Err(err),
                    _ => continue, // Includes unauthenticated packets and all domain names.
                };
                let id = control.client_session_id;
                let (target, body) = if matches!(route.role, RelayRole::Exit { .. }) {
                    let Some(packet) = Frame::Request.decode(target, &buf[..n]) else { continue };
                    packet
                } else {
                    if target == EXIT_ADDR { continue; }
                    (target, &buf[..n])
                };
                if route.probe_only && (target != PROBE_ADDR || body.len() != PROBE_LEN) {
                    continue;
                }
                if !sessions.contains_key(&id) || sessions[&id].is_closed() {
                    if tasks.len() >= MAX_SESSIONS { continue; }
                    let (tx, rx) = mpsc::channel(8);
                    let socket = listener.clone();
                    let route = route.clone();
                    tasks.spawn(async move {
                        session(id, socket, rx, route).await;
                        id
                    });
                    sessions.insert(id, tx);
                }
                // A slow destination cannot block unrelated sessions.
                let _ = sessions[&id].try_send(Packet { peer, target, id: control.packet_id, body: body.to_vec() });
            }
        }
    }
}

enum Upstream {
    Target(UdpSocket),
    Exit(Box<ExitSocket>),
}

// Each incoming association gets a separate connected SS client socket.
// Neither session identifiers nor packet numbers cross the relay boundary.
struct ExitSocket {
    socket: Listener,
    request: UdpSocketControlData,
    server: Option<u64>,
    replies: PacketWindowFilter,
    expires: Instant,
}

impl ExitSocket {
    fn accepts(&mut self, reply: &UdpSocketControlData) -> bool {
        if reply.client_session_id != self.request.client_session_id
            || reply.server_session_id == 0
            || reply.server_session_id == reply.client_session_id
            || self.server.is_some_and(|id| id != reply.server_session_id)
            || !self.replies.validate_packet_id(reply.packet_id, u64::MAX)
        {
            return false;
        }
        self.server = Some(reply.server_session_id);
        self.expires = Instant::now() + IDLE;
        true
    }
}

impl Upstream {
    async fn open(route: &Route) -> io::Result<Self> {
        let Some(config) = route.upstream()? else {
            return Ok(Self::Target(
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?,
            ));
        };
        let mut request = UdpSocketControlData::default();
        request.client_session_id = getrandom::u64().map_err(io::Error::other)?;
        if request.client_session_id == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self::Exit(Box::new(ExitSocket {
            socket: ProxySocket::connect(route.client.clone(), config).await?,
            request,
            server: None,
            replies: PacketWindowFilter::new(),
            expires: Instant::now() + IDLE,
        })))
    }

    // A restarted exit uses a different server ID. Never unpin it or clear
    // replay history on a live socket. A silent leg can only be replaced
    // wholesale, with a fresh socket, client ID and destination set.
    fn expire(current: &mut Option<Self>, allowed: &mut HashSet<SocketAddr>, now: Instant) {
        if matches!(current, Some(Self::Exit(exit)) if now >= exit.expires) {
            *current = None;
            allowed.clear();
        }
    }

    async fn send(&mut self, packet: &Packet) -> io::Result<()> {
        match self {
            Self::Target(socket) => {
                socket.send_to(&packet.body, packet.target).await?;
            }
            Self::Exit(exit) => {
                let target = Address::SocketAddress(EXIT_ADDR);
                let data = Frame::Request.datagram(packet.target, &packet.body)?;
                // Consume each counter once, even if the kernel rejects the send.
                let control = exit.request.clone();
                exit.request.packet_id = control
                    .packet_id
                    .checked_add(1)
                    .ok_or(io::ErrorKind::InvalidData)?;
                exit.socket.send_with_ctrl(&target, &control, &data).await?;
            }
        }
        Ok(())
    }

    async fn recv(
        &mut self,
        buf: &mut [u8],
        allowed: &HashSet<SocketAddr>,
    ) -> Option<(usize, SocketAddr)> {
        match self {
            Self::Target(socket) => {
                let (n, source) = socket.recv_from(buf).await.ok()?;
                allowed.contains(&source).then_some((n, source))
            }
            Self::Exit(exit) => {
                let (n, Address::SocketAddress(source), _, Some(reply)) =
                    exit.socket.recv_with_ctrl(buf).await.ok()?
                else {
                    return None;
                };
                let (source, body) = Frame::Reply.decode(source, &buf[..n])?;
                let size = body.len();
                if !allowed.contains(&source)
                    || (source == PROBE_ADDR && size != PROBE_LEN)
                    || !exit.accepts(&reply)
                {
                    return None;
                }
                buf.copy_within(HEADER_LEN..n, 0);
                Some((size, source))
            }
        }
    }
}

async fn session(
    id: u64,
    listener: Arc<Listener>,
    mut packets: mpsc::Receiver<Packet>,
    route: Arc<Route>,
) {
    let mut filter = PacketWindowFilter::new();
    let mut upstream: Option<Upstream> = None;
    let mut allowed = HashSet::new();
    let mut response = UdpSocketControlData::default();
    response.client_session_id = id;
    let Ok(random_id) = getrandom::u64() else {
        return;
    };
    if random_id == 0 || random_id == id {
        return;
    }
    response.server_session_id = random_id;
    let mut peer = None;
    let mut buf = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    let mut expires = Instant::now() + IDLE;

    loop {
        let (source, data) = tokio::select! {
            biased;
            _ = sleep_until(expires) => return,
            next = packets.recv() => {
                let Some(packet) = next else { return };
                if !filter.validate_packet_id(packet.id, u64::MAX) {
                    continue;
                }
                // Update the return address only after successful replay checks.
                peer = Some(packet.peer);
                expires = Instant::now() + IDLE;
                let probe = packet.target == PROBE_ADDR;
                if probe && packet.body.len() != PROBE_LEN { continue; }
                if probe && !matches!(route.role, RelayRole::Entry { .. }) {
                    (PROBE_ADDR, packet.body)
                } else {
                    Upstream::expire(&mut upstream, &mut allowed, Instant::now());
                    if !allowed.contains(&packet.target) &&
                        (allowed.len() >= MAX_TARGETS || (!probe && !route.policy.allows(packet.target))) {
                        continue;
                    }
                    if upstream.is_none() {
                        upstream = Upstream::open(&route).await.ok();
                    }
                    if let Some(socket) = &mut upstream &&
                        socket.send(&packet).await.is_ok() {
                        allowed.insert(packet.target);
                    }
                    continue;
                }
            }
            result = async {
                match &mut upstream {
                    Some(socket) => socket.recv(&mut buf, &allowed).await,
                    None => pending().await,
                }
            } => {
                let Some((n, source)) = result else { continue; };
                (source, buf[..n].to_vec())
            }
        };
        let Some(peer) = peer else { continue };
        let (source, data) = if matches!(route.role, RelayRole::Exit { .. }) {
            let Ok(framed) = Frame::Reply.datagram(source, &data) else {
                continue;
            };
            (EXIT_ADDR, framed)
        } else {
            (source, data)
        };
        let addr = Address::SocketAddress(source);
        let _ = listener
            .send_to_with_ctrl(peer, &addr, &response, &data)
            .await;
        let Some(next) = response.packet_id.checked_add(1) else {
            return;
        };
        response.packet_id = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Egress;
    use waymesh_link::Endpoint;

    #[test]
    fn inter_relay_datagrams_are_bounded_and_directional() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1234));
        let data = vec![0xa5; MAX_BODY];
        let bytes = Frame::Reply.datagram(addr, &data).unwrap();
        assert_eq!(bytes.len() + 82, 65_507);
        assert_eq!(
            Frame::Reply.decode(EXIT_ADDR, &bytes),
            Some((addr, data.as_slice()))
        );
        assert!(Frame::Request.decode(EXIT_ADDR, &bytes).is_none());
        assert!(Frame::Reply.decode(addr, &bytes).is_none());
        assert!(Frame::Reply.datagram(addr, &vec![0; MAX_BODY + 1]).is_err());
        assert!(
            Frame::Reply
                .decode(EXIT_ADDR, &vec![0; bytes.len() + 1])
                .is_none()
        );
        assert!(Frame::Reply.header(EXIT_ADDR).is_err());
    }

    #[tokio::test]
    async fn silent_exit_rotates_only_after_timeout_and_rejects_prior_session() {
        let local = Ipv4Addr::LOCALHOST;
        let listener = UdpSocket::bind((local, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = Endpoint::generate(local, addr.port()).unwrap();
        let route = Route::new(
            RelayRole::Entry {
                upstream: Box::new(peer.server_config().unwrap()),
            },
            Egress {
                upstream: Some(addr),
                ..Egress::default()
            },
        );
        let mut current = Some(Upstream::open(&route).await.unwrap());
        let Some(Upstream::Exit(exit)) = &mut current else {
            panic!()
        };
        let mut prior = UdpSocketControlData::default();
        prior.client_session_id = exit.request.client_session_id;
        prior.server_session_id = 1;
        assert!(exit.accepts(&prior));
        let expires = exit.expires;
        let mut allowed = HashSet::from([PROBE_ADDR]);
        Upstream::expire(&mut current, &mut allowed, expires - Duration::from_secs(1));
        let Some(Upstream::Exit(exit)) = &mut current else {
            panic!()
        };
        assert_eq!(exit.request.client_session_id, prior.client_session_id);
        assert!(allowed.contains(&PROBE_ADDR));
        assert!(!exit.accepts(&prior));
        Upstream::expire(&mut current, &mut allowed, expires);
        assert!(current.is_none());
        current = Some(Upstream::open(&route).await.unwrap());
        let Some(Upstream::Exit(exit)) = &mut current else {
            panic!()
        };
        assert_ne!(exit.request.client_session_id, prior.client_session_id);
        assert!(allowed.is_empty());
        prior.packet_id += 1;
        assert!(!exit.accepts(&prior));
        let mut fresh = UdpSocketControlData::default();
        fresh.client_session_id = exit.request.client_session_id;
        fresh.server_session_id = 2;
        assert!(exit.accepts(&fresh));
        assert!(!exit.accepts(&fresh));
    }
}
