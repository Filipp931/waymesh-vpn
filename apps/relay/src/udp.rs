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
use waymesh_link::{PROBE_ADDR, PROBE_LEN};

use crate::egress::Egress;

pub type Listener = ProxySocket<shadowsocks::net::UdpSocket>;
const MAX_SESSIONS: usize = 512;
const MAX_TARGETS: usize = 128;
// Longer than twice the protocol's 30 second timestamp tolerance.
const IDLE: Duration = Duration::from_secs(120);

struct Packet {
    peer: SocketAddr,
    target: SocketAddr,
    id: u64,
    body: Vec<u8>,
}

pub async fn run(listener: Listener, policy: Egress) -> io::Result<()> {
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
                    Ok((n, peer, Address::SocketAddress(target), _, Some(control))) => (n, peer, target, control),
                    Err(ProxySocketError::IoError(err)) => return Err(err),
                    _ => continue, // Includes unauthenticated packets and all domain names.
                };
                let id = control.client_session_id;
                if !sessions.contains_key(&id) || sessions[&id].is_closed() {
                    if tasks.len() >= MAX_SESSIONS { continue; }
                    let (tx, rx) = mpsc::channel(8);
                    let socket = listener.clone();
                    tasks.spawn(async move {
                        session(id, socket, rx, policy).await;
                        id
                    });
                    sessions.insert(id, tx);
                }
                // A slow destination cannot block unrelated sessions.
                let _ = sessions[&id].try_send(Packet { peer, target, id: control.packet_id, body: buf[..n].to_vec() });
            }
        }
    }
}

async fn session(
    id: u64,
    listener: Arc<Listener>,
    mut packets: mpsc::Receiver<Packet>,
    policy: Egress,
) {
    let mut filter = PacketWindowFilter::new();
    let mut upstream: Option<UdpSocket> = None;
    let mut allowed = HashSet::new();
    let mut response = UdpSocketControlData::default();
    response.client_session_id = id;
    let Ok(random_id) = getrandom::u64() else {
        return;
    };
    if random_id == id {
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
                if packet.target == PROBE_ADDR {
                    if packet.body.len() != PROBE_LEN { continue; }
                    (PROBE_ADDR, packet.body)
                } else {
                    if !allowed.contains(&packet.target) &&
                        (allowed.len() >= MAX_TARGETS || !policy.allows(packet.target)) {
                        continue;
                    }
                    if upstream.is_none() {
                        upstream = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok();
                    }
                    if let Some(socket) = &upstream &&
                        socket.send_to(&packet.body, packet.target).await.is_ok() {
                        allowed.insert(packet.target);
                    }
                    continue;
                }
            }
            result = async {
                match &upstream {
                    Some(socket) => socket.recv_from(&mut buf).await,
                    None => pending().await,
                }
            } => {
                let Ok((n, source)) = result else { continue; };
                if !allowed.contains(&source) { continue; }
                (source, buf[..n].to_vec())
            }
        };
        let Some(peer) = peer else { continue };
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
