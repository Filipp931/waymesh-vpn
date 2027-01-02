use sail_netstack::{
    SendControl, SeqNumber, TcpFlags, emit_tcp_segment, emit_udp_packet, parse_ip_packet,
    parse_tcp_segment, parse_udp_datagram,
};
use shadowsocks_service::shadowsocks::{
    ProxyListener, ProxySocket, config::ServerType, context::Context, relay::socks5::Address,
};
use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpSocket,
    sync::{mpsc, watch},
    task::JoinSet,
};
use waymesh_engine::{
    ChannelEndpoint, Egress, Protocol, Server, ServerConfig, Transport, TunPacketFlow,
    generate_pair_for,
};
use waymesh_link::{Endpoint, Method, PROBE_ADDR, PROBE_LEN, desktop::TUN_IP};

// Reserve both transports until the pair is ready. Keep the unused socket
// through restarts so other fixtures cannot claim this relay's port.
pub(crate) struct PortGuard {
    tcp: Option<TcpSocket>,
    udp: Option<UdpSocket>,
}

pub(crate) fn loopback_pair() -> (SocketAddr, TcpSocket, UdpSocket) {
    let mut rejected = Vec::new();
    loop {
        let tcp = TcpSocket::new_v4().unwrap();
        tcp.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = tcp.local_addr().unwrap();
        match UdpSocket::bind(addr) {
            Ok(udp) => return (addr, tcp, udp),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => rejected.push(tcp),
            Err(err) => panic!("UDP reservation failed: {:?}", err.kind()),
        }
        assert!(rejected.len() < 128, "no matching UDP port");
    }
}

pub(crate) async fn relay(
    protocol: Protocol,
) -> (ChannelEndpoint, Server, ServerConfig, PortGuard) {
    let (addr, tcp, udp) = loopback_pair();
    let (client, config) = generate_pair_for(protocol, addr, addr).unwrap();
    let mut guard = PortGuard {
        tcp: Some(tcp),
        udp: Some(udp),
    };
    match protocol.transport() {
        Transport::Tcp => guard.tcp = None,
        Transport::Udp => guard.udp = None,
    }
    let server = config
        .start(Egress::ProbesOnly)
        .await
        .unwrap_or_else(|e| panic!("cannot start {protocol}: {e:?}"));
    (client.into(), server, config, guard)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Echo {
    Tcp(Method, u8),
    Udp(Method, u8, u64),
}

// Use the original shadowsocks-rust server implementation on loopback.
pub(crate) async fn ss(
    method: Method,
    tasks: &mut JoinSet<()>,
    observed: mpsc::Sender<Echo>,
) -> ChannelEndpoint {
    ss_echo(method, tasks, observed, watch::channel(PROBE_ADDR).1).await
}

// Echo exactly one synthetic target locally. During an outage we can refuse
// the health challenge while observing the encrypted path for other traffic.
pub(crate) async fn ss_echo(
    method: Method,
    tasks: &mut JoinSet<()>,
    observed: mpsc::Sender<Echo>,
    target: watch::Receiver<SocketAddr>,
) -> ChannelEndpoint {
    let mut endpoint = Endpoint::generate_with_method(Ipv4Addr::LOCALHOST, 1024, method).unwrap();
    let mut config = endpoint.server_config().unwrap();
    let context = Context::new_shared(ServerType::Server);
    let mut rejected = Vec::new();
    let (tcp, udp) = loop {
        config.set_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let tcp = ProxyListener::bind(context.clone(), &config).await.unwrap();
        config.set_addr(tcp.local_addr().unwrap());
        if let Ok(udp) = ProxySocket::bind(context.clone(), &config).await {
            break (tcp, udp);
        }
        rejected.push(tcp);
        assert!(rejected.len() < 128, "no matching UDP port");
    };
    endpoint.port = tcp.local_addr().unwrap().port();
    let tcp_observed = observed.clone();
    let tcp_target = target.clone();
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let address = stream.handshake().await.unwrap();
            if address != Address::SocketAddress(*tcp_target.borrow()) {
                assert!(
                    address == Address::SocketAddress(PROBE_ADDR),
                    "unexpected TCP target"
                );
                continue;
            }
            let mut data = [0; PROBE_LEN];
            stream.read_exact(&mut data).await.unwrap();
            tcp_observed.try_send(Echo::Tcp(method, data[0])).unwrap();
            stream.write_all(&data).await.unwrap();
        }
    });
    tasks.spawn(async move {
        // shadowsocks 1.25 caches UDP ciphers by method, key pointer and
        // session ID. A new fixture can reuse a previous key's allocation.
        static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);
        let mut session = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let mut buf = vec![0; 65536];
        loop {
            let (n, peer, address, _, control) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
            assert_eq!(n, PROBE_LEN);
            if address != Address::SocketAddress(*target.borrow()) {
                assert!(
                    address == Address::SocketAddress(PROBE_ADDR),
                    "unexpected UDP target"
                );
                continue;
            }
            let mut reply = control.unwrap();
            if session == reply.client_session_id {
                session = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
            }
            reply.server_session_id = session;
            observed
                .try_send(Echo::Udp(method, buf[0], reply.server_session_id))
                .unwrap();
            udp.send_to_with_ctrl(peer, &address, &reply, &buf[..n])
                .await
                .unwrap();
        }
    });
    endpoint.into()
}

pub(crate) trait Packets {
    async fn emit(&mut self, data: Vec<u8>);
    async fn packet(&mut self) -> Vec<u8>;
}

impl Packets for TunPacketFlow {
    async fn emit(&mut self, data: Vec<u8>) {
        self.uplink.send(data).await.unwrap();
    }

    async fn packet(&mut self) -> Vec<u8> {
        self.downlink.recv().await.unwrap()
    }
}

impl Packets for DuplexStream {
    async fn emit(&mut self, data: Vec<u8>) {
        self.write_all(&data).await.unwrap();
    }

    async fn packet(&mut self) -> Vec<u8> {
        let mut head = [0; 4];
        self.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0] >> 4, 4);
        let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let mut bytes = vec![0; size];
        bytes[..4].copy_from_slice(&head);
        self.read_exact(&mut bytes[4..]).await.unwrap();
        bytes
    }
}

pub(crate) async fn roundtrip(peer: &mut impl Packets, port: u16, marker: u8) {
    roundtrip_to(peer, port, marker, PROBE_ADDR).await
}

pub(crate) async fn roundtrip_to(
    peer: &mut impl Packets,
    port: u16,
    marker: u8,
    target: SocketAddr,
) {
    let source = SocketAddr::from((TUN_IP, port));
    let body = [marker; PROBE_LEN];
    let bytes = emit_udp_packet(source, target, &body, 64, 1).unwrap();
    peer.emit(bytes).await;
    loop {
        let bytes = peer.packet().await;
        if let Ok(reply) = parse_udp_datagram(parse_ip_packet(&bytes, true).unwrap(), true) {
            assert!(
                (reply.source, reply.destination) == (target, source),
                "wrong UDP flow"
            );
            assert!(reply.payload == body, "wrong UDP echo");
            break;
        }
    }
    let syn = SendControl {
        sequence: SeqNumber::new(700),
        acknowledgment: SeqNumber::new(0),
        flags: TcpFlags::SYN,
        window: 32_000,
    };
    peer.emit(emit_tcp_segment(source, target, syn, &[], 64, 2).unwrap())
        .await;
    let ack = loop {
        let bytes = peer.packet().await;
        let segment = parse_tcp_segment(parse_ip_packet(&bytes, true).unwrap(), true).unwrap();
        if segment.destination != source {
            continue;
        }
        assert!(segment.meta.flags.contains(TcpFlags::SYN));
        assert_eq!(segment.meta.acknowledgment, Some(SeqNumber::new(701)));
        break SendControl {
            sequence: SeqNumber::new(701),
            acknowledgment: segment.meta.sequence.wrapping_add(1),
            flags: TcpFlags::ACK,
            window: 32_000,
        };
    };
    peer.emit(emit_tcp_segment(source, target, ack, &body, 64, 3).unwrap())
        .await;
    loop {
        let bytes = peer.packet().await;
        let reply = parse_tcp_segment(parse_ip_packet(&bytes, true).unwrap(), true).unwrap();
        if reply.destination == source && !reply.payload.is_empty() {
            assert!(reply.source == target, "wrong TCP flow");
            assert!(reply.payload == body, "wrong TCP echo");
            return;
        }
    }
}
