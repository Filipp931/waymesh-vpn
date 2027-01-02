use super::*;
use crate::{Client, Protocol, Server, Transport, generate_pair_for};
use tokio::net::TcpListener;

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const LIMIT: Duration = Duration::from_secs(5);

// The userspace WireGuard IP stack rejects a reply sourced from 127/8.
// Present a synthetic inner address, but use only the bound loopback socket.
pub(super) fn alias(target: SocketAddr) -> SocketAddr {
    (Ipv4Addr::new(192, 0, 2, 2), target.port()).into()
}

impl Egress {
    pub(super) fn fixture_targets(self) -> impl Iterator<Item = SocketAddr> {
        let targets = match self {
            Self::Fixture(first, second) => [Some(first), second],
            _ => [None, None],
        };
        targets
            .into_iter()
            .flatten()
            .filter(|target| target.ip().is_loopback())
    }

    pub(super) fn fixture_socket(self, addr: SocketAddr) -> SocketAddr {
        if matches!(self, Self::Fixture(..)) {
            self.fixture_targets()
                .find(|&target| addr == alias(target))
                .unwrap()
        } else {
            addr
        }
    }
}

async fn launch(protocol: Protocol, policy: Egress) -> (Client, Server) {
    let addr = match protocol.transport() {
        Transport::Tcp => TcpListener::bind(LOCAL)
            .await
            .unwrap()
            .local_addr()
            .unwrap(),
        Transport::Udp => UdpSocket::bind(LOCAL).await.unwrap().local_addr().unwrap(),
    };
    let (client, server) = generate_pair_for(protocol, addr, addr)
        .unwrap_or_else(|e| panic!("generating {protocol}: {e}"));
    let server = server.start(policy).await.unwrap();
    let client = client.start().await.unwrap();
    (client, server)
}

#[test]
fn raw_dns_private_and_non_ipv4_targets_are_refused() {
    for policy in [Egress::ProbesOnly, Egress::Relay] {
        assert!(
            policy
                .destination(&Address::Domain("host.invalid".into(), 80))
                .is_err()
        );
        assert_eq!(
            policy.destination(&Address::Ip(PROBE_ADDR)).unwrap(),
            PROBE_ADDR
        );
        for target in [
            "0.0.0.0:53",
            "10.0.0.1:80",
            "100.64.0.1:80",
            "169.254.169.254:80",
            "127.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:53",
            "192.0.2.1:2",
            "224.0.0.1:53",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "198.51.100.1:0",
        ] {
            assert!(
                policy
                    .destination(&Address::Ip(target.parse().unwrap()))
                    .is_err()
            );
        }
    }
    #[cfg(target_os = "linux")]
    assert!(!off_host(Ipv4Addr::LOCALHOST));
}

#[tokio::test]
async fn authenticated_session_forwards_only_to_the_loopback_fixture() {
    for protocol in Protocol::ALL {
        forwarding(protocol).await;
    }
}

async fn forwarding(protocol: Protocol) {
    let tcp = TcpListener::bind(LOCAL).await.unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(target).await.unwrap();
    let (client, server) = launch(protocol, Egress::Fixture(target, None)).await;
    let target = alias(target);
    const SIZES: [usize; 3] = [1200, 1372, 1472];
    let payload: Vec<u8> = (0..65_537).map(|i| (i % 251) as u8).collect();
    let peer = async {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut bytes = vec![0; payload.len()];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload);
        stream.write_all(&bytes).await.unwrap();
        let mut bytes = [0; 2048];
        for size in SIZES {
            let (n, src) = udp.recv_from(&mut bytes).await.unwrap();
            assert_eq!(bytes[..n], payload[..size]);
            udp.send_to(&bytes[..n], src).await.unwrap();
        }
    };
    let forward = async {
        let mut stream = client
            .dial_tcp(target, LIMIT)
            .await
            .unwrap_or_else(|e| panic!("opening TCP over {protocol}: {e}"));
        stream.write_all(&payload).await.unwrap();
        let mut response = vec![0; payload.len()];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
        let socket = client.dial_udp(target, LIMIT).await.unwrap();
        let mut buf = [0; 2048];
        for size in SIZES {
            socket
                .send(&payload[..size])
                .await
                .unwrap_or_else(|_| panic!("sending {size} bytes over {protocol}"));
            let (n, addr) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(addr, Address::Ip(target));
            assert_eq!(buf[..n], payload[..size]);
        }
    };
    timeout(LIMIT, async {
        tokio::join!(peer, forward);
    })
    .await
    .unwrap_or_else(|_| panic!("timed out forwarding {protocol}"));
    client.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[tokio::test]
async fn wireguard_tun_returns_late_udp_replies_from_both_requested_ports() {
    use sail_netstack::{emit_udp_packet, parse_ip_packet, parse_udp_datagram};
    use waymesh_link::desktop::TUN_IP;

    let first = UdpSocket::bind(LOCAL).await.unwrap();
    let second = UdpSocket::bind(LOCAL).await.unwrap();
    let policy = Egress::Fixture(
        first.local_addr().unwrap(),
        Some(second.local_addr().unwrap()),
    );
    let (client, server) = launch(Protocol::Wireguard, policy).await;
    let mut flow = client.attach_tun(1400, 8).await.unwrap();
    let source = SocketAddr::from((TUN_IP, 31000));

    timeout(LIMIT, async {
        // Keep one TUN association and let both requests reach the application
        // before answering the second one first.
        let mut requests = Vec::new();
        for (socket, marker) in [(&first, 1u8), (&second, 2)] {
            let target = alias(socket.local_addr().unwrap());
            let packet = emit_udp_packet(source, target, &[marker], 64, marker.into()).unwrap();
            flow.uplink.send(packet).await.unwrap();
            let mut buf = [0; 2];
            let (n, relay) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[..n], [marker]);
            requests.push((socket, relay, target, marker));
        }
        assert_eq!(requests[0].1, requests[1].1);
        for (socket, relay, target, marker) in requests.into_iter().rev() {
            socket.send_to(&[marker], relay).await.unwrap();
            let packet = flow.downlink.recv().await.unwrap();
            let reply = parse_udp_datagram(parse_ip_packet(&packet, true).unwrap(), true).unwrap();
            assert_eq!((reply.source, reply.destination), (target, source));
            assert_eq!(reply.payload, [marker]);
        }
    })
    .await
    .unwrap();
    client.detach_tun().await.unwrap();
    client.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[tokio::test]
async fn probe_only_cannot_dial_a_local_tcp_or_udp_listener() {
    for protocol in Protocol::ALL {
        denied(protocol, Egress::ProbesOnly).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn relay_cannot_dial_a_local_tcp_or_udp_listener() {
    for protocol in Protocol::ALL {
        denied(protocol, Egress::Relay).await;
    }
}

async fn denied(protocol: Protocol, policy: Egress) {
    let tcp = TcpListener::bind(LOCAL).await.unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(target).await.unwrap();
    let (client, server) = launch(protocol, policy).await;
    client.probe().await.unwrap();
    // A client handshake may finish before the server decides on egress.
    // Wait for that decision rather than using a successful dial as proof.
    timeout(LIMIT, async {
        if let Ok(mut stream) = client.dial_tcp(target, LIMIT).await
            && stream.write_all(b"denied").await.is_ok()
        {
            assert!(!matches!(stream.read(&mut [0]).await, Ok(1..)));
        }
        if let Ok(socket) = client.dial_udp(target, LIMIT).await {
            let _ = socket.send(b"denied").await;
        }
        client.probe().await.unwrap();
    })
    .await
    .unwrap();
    client.stop().await.unwrap();
    server.stop().await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), tcp.accept())
            .await
            .is_err()
    );
    assert_eq!(
        udp.try_recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn later_udp_packets_cannot_change_policy_or_inject_a_reply() {
    let allowed = UdpSocket::bind(LOCAL).await.unwrap();
    let other = UdpSocket::bind(LOCAL).await.unwrap();
    let target = allowed.local_addr().unwrap();
    let mut relay = UdpRelay {
        socket: Arc::new(UdpSocket::bind(LOCAL).await.unwrap()),
        targets: Arc::new(Mutex::new(HashSet::new())),
        policy: Egress::Fixture(target, None),
    };
    let addr = relay.socket.local_addr().unwrap();
    let target = alias(target);
    relay.send_to(b"hello", &Address::Ip(target)).await.unwrap();
    for denied in [
        Address::Ip(other.local_addr().unwrap()),
        Address::Domain("other.invalid".into(), 53),
    ] {
        assert!(relay.send_to(b"denied", &denied).await.is_err());
    }
    other.send_to(b"unrequested", addr).await.unwrap();
    allowed.send_to(b"response", addr).await.unwrap();
    let mut buf = [0; 128];
    let (n, src) = timeout(LIMIT, relay.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"response");
    assert_eq!(src, Address::Ip(target));
}
