use super::*;
use crate::{Client, Server, generate_pair};
use tokio::net::TcpListener;

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const LIMIT: Duration = Duration::from_secs(5);

async fn launch(policy: Egress) -> (Client, Server) {
    let addr = TcpListener::bind(LOCAL)
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (client, server) = generate_pair(addr, addr).unwrap();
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
    let tcp = TcpListener::bind(LOCAL).await.unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(target).await.unwrap();
    let (client, server) = launch(Egress::Fixture(target)).await;
    let payload: Vec<u8> = (0..65_537).map(|i| (i % 251) as u8).collect();
    let peer = async {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut bytes = vec![0; payload.len()];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload);
        stream.write_all(&bytes).await.unwrap();
        let mut bytes = [0; 2048];
        let (n, src) = udp.recv_from(&mut bytes).await.unwrap();
        assert_eq!(bytes[..n], payload[..1200]);
        udp.send_to(&bytes[..n], src).await.unwrap();
    };
    let forward = async {
        let mut stream = client.dial_tcp(target, LIMIT).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        let mut response = vec![0; payload.len()];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
        let socket = client.dial_udp(target, LIMIT).await.unwrap();
        socket.send(&payload[..1200]).await.unwrap();
        let mut buf = [0; 2048];
        let (n, addr) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(addr, Address::Ip(target));
        assert_eq!(buf[..n], payload[..1200]);
    };
    timeout(LIMIT, async {
        tokio::join!(peer, forward);
    })
    .await
    .unwrap();
    client.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[tokio::test]
async fn probe_only_cannot_dial_a_local_tcp_or_udp_listener() {
    let tcp = TcpListener::bind(LOCAL).await.unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(target).await.unwrap();
    let (client, server) = launch(Egress::ProbesOnly).await;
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
        policy: Egress::Fixture(target),
    };
    let addr = relay.socket.local_addr().unwrap();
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
