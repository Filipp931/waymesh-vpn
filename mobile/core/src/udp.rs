use std::{net::SocketAddrV4, sync::Arc, time::Duration};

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
    sync::mpsc,
    time::{Instant, sleep_until, timeout},
};

use crate::{Flow, Packet, Relay, dns, packet::datagram};

const IDLE: Duration = Duration::from_secs(60);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub type Request = (SocketAddrV4, Packet);

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub enum Route {
    Flow(Flow),
    Resolver(SocketAddrV4),
}

impl Route {
    pub fn new(key: Flow, body: &[u8]) -> Self {
        if key.target.port() == 53 && dns::question(body, false).is_some() {
            Self::Resolver(key.target)
        } else {
            Self::Flow(key)
        }
    }
}

pub async fn run(
    route: Route,
    mut input: mpsc::Receiver<Request>,
    output: mpsc::Sender<Packet>,
    relay: Arc<Relay>,
) {
    let mut previous = None;
    while let Ok(id) = getrandom::u64() {
        if previous == Some(id) {
            return;
        }
        match session(route, &mut input, &output, &relay, id).await {
            SessionEnd::Reopen => previous = Some(id),
            SessionEnd::Close => return,
        }
    }
}

enum SessionEnd {
    Reopen,
    Close,
}

async fn session(
    route: Route,
    input: &mut mpsc::Receiver<Request>,
    output: &mpsc::Sender<Packet>,
    relay: &Relay,
    id: u64,
) -> SessionEnd {
    let Ok(Ok(socket)) = timeout(
        SEND_TIMEOUT,
        ProxySocket::connect(relay.context.clone(), &relay.config),
    )
    .await
    else {
        return SessionEnd::Close;
    };
    let target = match route {
        Route::Flow(key) => key.target,
        Route::Resolver(target) => target,
    };
    let addr = Address::SocketAddress(target.into());
    let mut pending = dns::Pending::default();
    let mut control = UdpSocketControlData::default();
    control.client_session_id = id;
    let mut server_id = None;
    let mut window = PacketWindowFilter::new();
    let mut buf = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    let mut expires = Instant::now() + IDLE;
    loop {
        let retiring = pending.retiring();
        if retiring {
            let Some(deadline) = pending.last_expiry() else {
                return SessionEnd::Reopen;
            };
            expires = deadline;
        }
        tokio::select! {
            _ = sleep_until(expires) => {
                return if retiring { SessionEnd::Reopen } else { SessionEnd::Close };
            }
            body = input.recv(), if !retiring => {
                let Some((source, mut body)) = body else { return SessionEnd::Close; };
                if matches!(route, Route::Resolver(_))
                    && pending.query(source, &mut body, Instant::now()).is_none() {
                    continue;
                }
                let send = socket.send_with_ctrl(&addr, &control, &body);
                if !matches!(timeout(SEND_TIMEOUT, send).await, Ok(Ok(_))) { return SessionEnd::Close; }
                let Some(next) = control.packet_id.checked_add(1) else { return SessionEnd::Close; };
                control.packet_id = next;
                expires = Instant::now() + IDLE;
            }
            result = socket.recv_with_ctrl(&mut buf) => {
                let (n, from, header) = match result {
                    Ok((n, from, _, Some(header))) => (n, from, header),
                    Err(ProxySocketError::IoError(_)) => return SessionEnd::Close,
                    _ => continue,
                };
                if from != addr || header.client_session_id != id || header.server_session_id == id
                    || header.packet_id == u64::MAX {
                    continue;
                }
                // A restarted relay can reuse packet numbers under a new server ID.
                // Drop this reply and retire the client ID, window and DNS mappings
                // together. Never switch replay windows under the same client ID.
                if server_id.is_some_and(|s| s != header.server_session_id) {
                    return SessionEnd::Reopen;
                }
                if !window.validate_packet_id(header.packet_id, u64::MAX) {
                    continue;
                }
                server_id = Some(header.server_session_id);
                let client = match route {
                    Route::Flow(key) => key.source,
                    Route::Resolver(_) => {
                        let Some(client) = pending.answer(&mut buf[..n], Instant::now()) else {
                            continue;
                        };
                        client
                    }
                };
                if let Some(packet) = datagram(target, client, &buf[..n]) {
                    let _ = output.try_send(packet);
                    expires = Instant::now() + IDLE;
                }
            }
        }
    }
}
