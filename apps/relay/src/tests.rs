use super::*;
use shadowsocks::{ProxyClientStream, relay::udprelay::options::UdpSocketControlData};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::{TcpListener, UdpSocket};
use waymesh_link::Endpoint;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

async fn fixture() -> (Endpoint, Relay) {
    let mut endpoint = Endpoint::generate(LOCAL, 1024).unwrap();
    let mut config = endpoint.server_config().unwrap();
    config.set_addr(SocketAddr::from((LOCAL, 0)));
    let context = Context::new_shared(ServerType::Server);
    let tcp = ProxyListener::bind(context.clone(), &config).await.unwrap();
    endpoint.port = tcp.local_addr().unwrap().port();
    let udp = ProxySocket::bind(context, &endpoint.server_config().unwrap())
        .await
        .unwrap();
    (endpoint, Relay { tcp, udp })
}

#[tokio::test]
async fn authenticated_probe_requires_both_protocols() {
    let (endpoint, relay) = fixture().await;
    let task = tokio::spawn(relay.serve(Egress::default()));
    endpoint.probe().await.unwrap();

    let wrong = Endpoint::generate(LOCAL, endpoint.port).unwrap();
    assert!(matches!(wrong.probe().await, Err(waymesh_link::Error::Tcp)));
    endpoint.probe().await.unwrap();
    task.abort();
}

#[tokio::test]
async fn egress_only_to_exact_fixture() {
    timeout(Duration::from_secs(5), async {
        let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let target = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(target).await.unwrap();
        let (endpoint, relay) = fixture().await;
        let task = tokio::spawn(relay.serve(Egress {
            fixture: Some(target),
        }));
        let client = Context::new_shared(ServerType::Local);
        let cfg = endpoint.server_config().unwrap();
        let mut stream = ProxyClientStream::connect(client.clone(), &cfg, target)
            .await
            .unwrap();
        stream.write_all(b"test").await.unwrap();
        let (mut upstream, _) = tcp.accept().await.unwrap();
        let mut buf = [0; 4];
        upstream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"test");
        upstream.write_all(b"pong").await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        let socket = ProxySocket::connect(client, &cfg).await.unwrap();
        let mut control = UdpSocketControlData::default();
        control.client_session_id = getrandom::u64().unwrap();
        let addr = Address::SocketAddress(target);
        socket
            .send_with_ctrl(&addr, &control, b"test")
            .await
            .unwrap();
        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"test");
        udp.send_to(b"pong", peer).await.unwrap();
        let mut output = vec![0; 65536];
        let (n, source, _, reply) = socket.recv_with_ctrl(&mut output).await.unwrap();
        assert_eq!(&output[..n], b"pong");
        assert_eq!(source, addr);
        let first = reply.unwrap();
        assert_eq!(first.client_session_id, control.client_session_id);
        assert_ne!(first.server_session_id, control.client_session_id);
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn denies_loopback_and_names_after_handshake() {
    timeout(Duration::from_secs(5), async {
        let (endpoint, relay) = fixture().await;
        let cfg = endpoint.server_config().unwrap();
        let client = Context::new_shared(ServerType::Local);
        for address in [
            Address::DomainNameAddress("localhost".into(), 80),
            Address::SocketAddress(SocketAddr::from((LOCAL, endpoint.port))),
            Address::SocketAddress("[::ffff:127.0.0.1]:80".parse().unwrap()),
        ] {
            let mut stream = ProxyClientStream::connect(client.clone(), &cfg, address)
                .await
                .unwrap();
            stream.write_all(b"test").await.unwrap();
            let (incoming, _) = relay.tcp.accept().await.unwrap();
            let err = forward(incoming, Egress::default()).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    })
    .await
    .unwrap();
}
