use super::*;
use crate::tcp::{bind as bind_tcp, connect_target, forward};
use shadowsocks::relay::socks5::Address;
use shadowsocks::{ProxyClientStream, relay::udprelay::options::UdpSocketControlData};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use waymesh_link::{Endpoint, Method, RelayRole};

mod chain;

#[test]
fn temporary_relay_requires_one_bounded_direct_configuration_and_matching_port() {
    let key = format!("{}AQE=", "AQEB".repeat(10));
    let direct = format!(r#"{{"port":9001,"key":"{key}"}}"#);
    let exit =
        format!(r#"{{"port":9001,"key":"{key}","route":{{"exit":{{"source":"100.63.0.1"}}}}}}"#);
    assert!(relay_plan(exit.as_bytes()).is_ok());
    assert!(probe_config(format!("{exit}\n").as_bytes(), 9001).is_err());
    assert!(probe_config(direct.as_bytes(), 9001).is_err());
    let line = format!("{direct}\n");
    assert!(probe_config(line.as_bytes(), 9001).is_ok());
    assert!(probe_config(line.as_bytes(), 9002).is_err());
    assert!(probe_config(format!("{}{line}", " ".repeat(1024)).as_bytes(), 9001).is_err());
}

#[tokio::test]
async fn only_authenticated_probes_and_immediate_rebind_for_all_methods() {
    use waymesh_link::{PROBE_ADDR, PROBE_LEN};

    timeout(Duration::from_secs(10), async {
        for method in Method::ALL {
            let (endpoint, relay) = fixture(method).await;
            let target = UdpSocket::bind((LOCAL, 0)).await.unwrap();
            let addr = target.local_addr().unwrap();
            let mut route = Route::probes();
            // Even a destination normally allowed by the policy is refused.
            Arc::get_mut(&mut route).unwrap().policy.fixture = Some(addr);
            assert!(route.policy.allows(addr));
            let client = Context::new_shared(ServerType::Local);
            let config = endpoint.server_config().unwrap();
            let mut tcp = ProxyClientStream::connect(client.clone(), &config, addr)
                .await
                .unwrap();
            tcp.write_all(b"test").await.unwrap();
            let (incoming, _) = relay.tcp.accept().await.unwrap();
            let error = forward(incoming, route.clone()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            drop(tcp);

            let task = tokio::spawn(relay.serve(route));
            let udp = ProxySocket::connect(client, &config).await.unwrap();
            let mut control = UdpSocketControlData::default();
            control.client_session_id = getrandom::u64().unwrap();
            let body = [1; PROBE_LEN];
            udp.send_with_ctrl(&Address::SocketAddress(addr), &control, &body)
                .await
                .unwrap();
            control.packet_id += 1;
            let probe = Address::SocketAddress(PROBE_ADDR);
            udp.send_with_ctrl(&probe, &control, &body).await.unwrap();
            let mut received = vec![0; 65536];
            let (n, from, _, _) = udp.recv_with_ctrl(&mut received).await.unwrap();
            assert_eq!(from, probe);
            assert_eq!(received[..n], body);
            assert_eq!(
                target.try_recv_from(&mut received).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            for _ in 0..3 {
                let (tcp, udp) = endpoint.measure_probe().await.unwrap();
                assert!(tcp.is_some() && udp.is_some());
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let deployed = Relay::bind(&config).await.unwrap();
            let permanent =
                tokio::spawn(deployed.serve(Route::new(RelayRole::Direct, Egress::default())));
            endpoint.probe().await.unwrap();
            permanent.abort();
        }
    })
    .await
    .unwrap();
}

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const MAX_PORT_ATTEMPTS: usize = 128;

// TCP port zero can select a port reserved for UDP on Windows. Hold each
// rejected TCP listener until the next pair is bound so it cannot recur.
async fn bind_pair<T, U, F>(mut bind: impl FnMut() -> F) -> io::Result<(T, U)>
where
    F: Future<Output = (T, io::Result<U>)>,
{
    let mut rejected = Vec::new();
    loop {
        let (tcp, udp) = bind().await;
        match udp {
            Err(err)
                if rejected.len() + 1 < MAX_PORT_ATTEMPTS
                    && matches!(
                        err.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) =>
            {
                rejected.push(tcp);
            }
            result => return result.map(|udp| (tcp, udp)),
        }
    }
}

#[tokio::test]
async fn paired_bind_retries_only_port_conflicts_and_stops() {
    use io::ErrorKind::{AddrInUse, InvalidInput, PermissionDenied};

    let mut errors = [PermissionDenied, AddrInUse].into_iter();
    let mut attempts = 0;
    let (tcp, udp) = bind_pair(|| {
        attempts += 1;
        let udp = errors.next().map_or(Ok(attempts), |e| Err(e.into()));
        std::future::ready((attempts, udp))
    })
    .await
    .unwrap();
    assert_eq!((tcp, udp), (3, 3));

    for (kind, expected) in [(PermissionDenied, MAX_PORT_ATTEMPTS), (InvalidInput, 1)] {
        let mut attempts = 0;
        let err = bind_pair(|| {
            attempts += 1;
            std::future::ready(((), Err::<(), _>(kind.into())))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), kind);
        assert_eq!(attempts, expected);
    }
}

async fn fixture(method: Method) -> (Endpoint, Relay) {
    let mut endpoint = Endpoint::generate_with_method(LOCAL, 1024, method).unwrap();
    let (tcp, udp) = bind_pair(|| async {
        let mut config = endpoint.server_config().unwrap();
        let context = Context::new_shared(ServerType::Server);
        config.set_addr(SocketAddr::from((LOCAL, 0)));
        let tcp = bind_tcp(context.clone(), &config).await.unwrap();
        config.set_addr(tcp.local_addr().unwrap());
        let udp = ProxySocket::bind(context, &config).await;
        (tcp, udp.map_err(io::Error::from))
    })
    .await
    .unwrap();
    endpoint.port = tcp.local_addr().unwrap().port();
    (endpoint, Relay { tcp, udp })
}

#[tokio::test]
async fn accepted_relay_socket_disables_nagle() {
    let (_, relay) = fixture(Method::default()).await;
    let _peer = TcpStream::connect(relay.tcp.local_addr().unwrap())
        .await
        .unwrap();
    let (incoming, _) = relay.tcp.accept().await.unwrap();
    assert!(incoming.get_ref().nodelay().unwrap());
}

#[tokio::test]
async fn outbound_relay_socket_disables_nagle() {
    let target = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let stream = connect_target(target.local_addr().unwrap()).await.unwrap();
    assert!(stream.nodelay().unwrap());
}

#[tokio::test]
async fn authenticated_probe_requires_both_protocols() {
    let mut probes = JoinSet::new();
    for method in Method::ALL {
        probes.spawn(probe_method(method));
    }
    while let Some(result) = probes.join_next().await {
        result.unwrap();
    }
}

async fn probe_method(method: Method) {
    let (endpoint, relay) = fixture(method).await;
    let task = tokio::spawn(relay.serve(Route::new(RelayRole::Direct, Egress::default())));
    endpoint.probe().await.unwrap();

    let wrong = Endpoint::generate_with_method(LOCAL, endpoint.port, method).unwrap();
    assert!(matches!(wrong.probe().await, Err(waymesh_link::Error::Tcp)));
    if method == Method::Aes256Gcm {
        let mut mismatch = endpoint.clone();
        mismatch.method = Method::ChaCha20Poly1305;
        assert!(mismatch.probe().await.is_err());
    }
    endpoint.probe().await.unwrap();
    task.abort();
}

#[tokio::test]
async fn egress_only_to_exact_fixture() {
    for method in Method::ALL {
        egress_method(method, None).await;
    }
}

async fn egress_method(method: Method, via: Option<Method>) {
    timeout(Duration::from_secs(5), async {
        let (tcp, udp) = bind_pair(|| async {
            let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
            let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await;
            (tcp, udp)
        })
        .await
        .unwrap();
        let target = tcp.local_addr().unwrap();
        let (endpoint, relay) = fixture(method).await;
        let mut tasks = JoinSet::new();
        let route = if let Some(second) = via {
            let (exit, server) = fixture(second).await;
            assert!(endpoint.server_config().unwrap().key() != exit.server_config().unwrap().key());
            tasks.spawn(server.serve(chain::exit_route(Some(target))));
            chain::entry_route(&exit, Some(target))
        } else {
            Route::new(
                RelayRole::Direct,
                Egress {
                    fixture: Some(target),
                    ..Egress::default()
                },
            )
        };
        tasks.spawn(relay.serve(route));
        endpoint.probe().await.unwrap();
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
        if via.is_some() {
            chain::server_first(&endpoint, &tcp).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn denies_loopback_and_names_after_handshake() {
    timeout(Duration::from_secs(5), async {
        let (endpoint, relay) = fixture(Method::default()).await;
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
            let err = forward(incoming, Route::new(RelayRole::Direct, Egress::default()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    })
    .await
    .unwrap();
}
