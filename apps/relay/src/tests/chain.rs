use super::*;
use crate::egress::{EXIT_ADDR, Frame, HEADER_LEN};

fn framed(frame: Frame, addr: SocketAddr, body: &[u8]) -> Vec<u8> {
    [&frame.header(addr).unwrap()[..], body].concat()
}
use shadowsocks::relay::tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType};
use std::{future::poll_fn, pin::Pin};
use tokio::io::ReadBuf;
use waymesh_link::{PROBE_ADDR, PROBE_LEN};

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn encrypted_copy_preserves_pending_writes_and_half_closes() {
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, duplex};

    async fn leg(
        capacity: usize,
    ) -> (
        ProxyClientStream<DuplexStream>,
        ProxyServerStream<DuplexStream>,
    ) {
        let config = Endpoint::generate(LOCAL, 9001)
            .unwrap()
            .server_config()
            .unwrap();
        let (client, server) = duplex(capacity);
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(ServerType::Local),
            client,
            &config,
            EXIT_ADDR,
        );
        let mut server = ProxyServerStream::from_stream(
            Context::new_shared(ServerType::Server),
            server,
            config.method(),
            config.key(),
        );
        client.write_all(b"init").await.unwrap();
        assert_eq!(
            server.handshake().await.unwrap(),
            Address::SocketAddress(EXIT_ADDR)
        );
        let mut init = [0; 4];
        server.read_exact(&mut init).await.unwrap();
        assert_eq!(&init, b"init");
        (client, server)
    }

    async fn exchange(
        mut sender: impl AsyncRead + AsyncWrite + Unpin,
        mut receiver: impl AsyncRead + AsyncWrite + Unpin,
    ) {
        // Queue three records. Each record exceeds the outgoing pipe's
        // capacity, so the first write stalls while more input is ready.
        let mut sent = Vec::new();
        for byte in 1..=3 {
            let block = [byte; 511];
            sender.write_all(&block).await.unwrap();
            sent.extend_from_slice(&block);
        }
        sender.shutdown().await.unwrap();
        let mut data = Vec::new();
        receiver.read_to_end(&mut data).await.unwrap();
        assert!(data == sent);

        // A FIN in one direction must not prevent a subsequent reply.
        receiver.write_all(b"after EOF").await.unwrap();
        receiver.shutdown().await.unwrap();
        data.clear();
        sender.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"after EOF");
    }

    timeout(LIMIT, async {
        for reverse in [false, true] {
            let (desktop, mut entry) = leg(if reverse { 256 } else { 4096 }).await;
            let (mut upstream, exit) = leg(if reverse { 4096 } else { 256 }).await;
            let (copied, ()) = tokio::join!(
                crate::tcp::copy_bidirectional(&mut entry, &mut upstream),
                async {
                    if reverse {
                        exchange(exit, desktop).await;
                    } else {
                        exchange(desktop, exit).await;
                    }
                }
            );
            let (sent, received) = copied.unwrap();
            assert_eq!(sent + received, 3 * 511 + 9);
        }
    })
    .await
    .unwrap();
}

pub(super) fn exit_route(fixture: Option<SocketAddr>) -> Arc<Route> {
    Route::new(
        RelayRole::Exit { source: LOCAL },
        Egress {
            fixture,
            ..Egress::default()
        },
    )
}

pub(super) fn entry_route(exit: &Endpoint, fixture: Option<SocketAddr>) -> Arc<Route> {
    Route::new(
        RelayRole::Entry {
            upstream: Box::new(exit.server_config().unwrap()),
        },
        Egress {
            fixture,
            upstream: Some(SocketAddr::from((LOCAL, exit.port))),
        },
    )
}

#[tokio::test]
async fn both_transports_and_probes_across_all_method_pairs() {
    for entry in Method::ALL {
        for exit in Method::ALL {
            egress_method(entry, Some(exit)).await;
        }
    }
}

// Exercise a header-only first write from the desktop. Use the library's
// encrypted stream with one fixed padding byte. Its higher-level client can
// choose zero padding at random, which its own server then rejects.
pub(super) async fn server_first(entry: &Endpoint, target: &TcpListener) {
    let client = Context::new_shared(ServerType::Local);
    let config = entry.server_config().unwrap();
    let socket = TcpStream::connect((LOCAL, entry.port)).await.unwrap();
    let mut stream = CryptoStream::from_stream(
        &client,
        socket,
        StreamType::Client,
        config.method(),
        config.key(),
    );
    let mut header = Vec::new();
    Address::SocketAddress(target.local_addr().unwrap()).write_to_buf(&mut header);
    header.extend_from_slice(&[0, 1, 42]);
    let n = poll_fn(|cx| Pin::new(&mut stream).poll_write_encrypted(cx, &header))
        .await
        .unwrap();
    assert_eq!(n, header.len());
    let (mut service, _) = target.accept().await.unwrap();
    service.write_all(b"hello").await.unwrap();
    let mut bytes = [0; 5];
    let mut received = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut stream).poll_read_decrypted(cx, &client, &mut received))
        .await
        .unwrap();
    assert_eq!(received.filled(), b"hello");
    assert!(stream.received_request_nonce() == Some(stream.sent_nonce()));
}

#[tokio::test]
async fn exit_requires_versioned_header_before_connecting() {
    timeout(LIMIT, async {
        let (exit, relay) = fixture(Method::default()).await;
        let config = exit.server_config().unwrap();
        let client = Context::new_shared(ServerType::Local);
        let target = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let addr = target.local_addr().unwrap();
        let route = exit_route(Some(addr));
        let [hi, lo] = addr.port().to_be_bytes();
        for (destination, header) in [
            (addr, [1, 127, 0, 0, 1, hi, lo]),
            (EXIT_ADDR, [2, 127, 0, 0, 1, hi, lo]),
            (EXIT_ADDR, [1, 127, 0, 0, 1, 0, 0]),
            (EXIT_ADDR, [1, 169, 254, 169, 254, hi, lo]),
        ] {
            let mut socket = ProxyClientStream::connect(client.clone(), &config, destination).await.unwrap();
            socket.write_all(&header).await.unwrap();
            let (incoming, _) = relay.tcp.accept().await.unwrap();
            let err = forward(incoming, route.clone()).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
        let direct = Route::new(RelayRole::Direct, Egress::default());
        let (connection, rejection) = tokio::join!(tcp::connect_exit(client.clone(), &config, addr), async {
            let (incoming, _) = relay.tcp.accept().await.unwrap();
            forward(incoming, direct).await
        });
        assert!(connection.is_err());
        assert_eq!(rejection.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(matches!(target.into_std().unwrap().accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        let task = tokio::spawn(relay.serve(route));
        let socket = tcp::connect_exit(client, &config, PROBE_ADDR).await.unwrap();
        assert!(socket.get_ref().nodelay().unwrap());
        task.abort();
    }).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrong_source_cannot_use_exit_or_consume_a_udp_sequence_number() {
    use shadowsocks::net::ConnectOpts;
    timeout(LIMIT, async {
        let (exit, relay) = fixture(Method::default()).await;
        let config = exit.server_config().unwrap();
        let client = Context::new_shared(ServerType::Local);
        let opts = ConnectOpts {
            bind_local_addr: Some(SocketAddr::from(([127, 0, 0, 2], 0))),
            ..ConnectOpts::default()
        };
        let mut tcp =
            ProxyClientStream::connect_with_opts(client.clone(), &config, EXIT_ADDR, &opts)
                .await
                .unwrap();
        tcp.write_all(&[1, 192, 0, 2, 1, 0, 1]).await.unwrap();
        tcp.write_all(&[3; PROBE_LEN]).await.unwrap();
        let wrong = ProxySocket::connect_with_opts(client.clone(), &config, &opts)
            .await
            .unwrap();
        let right = ProxySocket::connect(client, &config).await.unwrap();
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = getrandom::u64().unwrap();
        let addr = Address::SocketAddress(EXIT_ADDR);
        let data = framed(Frame::Request, PROBE_ADDR, &[1; PROBE_LEN]);
        for socket in [&wrong, &right] {
            socket.send_with_ctrl(&addr, &ctrl, &data).await.unwrap();
        }
        let task = tokio::spawn(relay.serve(exit_route(None)));
        let mut buf = vec![0; 65536];
        assert!(!matches!(tcp.read(&mut buf).await, Ok(n) if n > 0));
        let (n, source, _, reply) = right.recv_with_ctrl(&mut buf).await.unwrap();
        assert_eq!(source, addr);
        assert_eq!(&buf[..n], framed(Frame::Reply, PROBE_ADDR, &[1; PROBE_LEN]));
        assert_eq!(reply.unwrap().client_session_id, ctrl.client_session_id);
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn entry_requires_the_matching_tcp_reply_before_forwarding() {
    timeout(LIMIT, async {
        let (exit, relay) = fixture(Method::default()).await;
        let config = exit.server_config().unwrap();
        let client = Context::new_shared(ServerType::Local);
        for reply in [
            Frame::Request.header(PROBE_ADDR).unwrap().to_vec(),
            Frame::Reply.header((LOCAL, 23).into()).unwrap().to_vec(),
            vec![0x81; HEADER_LEN - 1],
        ] {
            let (attempt, ()) = tokio::join!(
                tcp::connect_exit(client.clone(), &config, PROBE_ADDR),
                async {
                    let (mut socket, _) = relay.tcp.accept().await.unwrap();
                    assert_eq!(
                        socket.handshake().await.unwrap(),
                        Address::SocketAddress(EXIT_ADDR)
                    );
                    let mut request = [0; HEADER_LEN];
                    socket.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, Frame::Request.header(PROBE_ADDR).unwrap());
                    socket.write_all(&reply).await.unwrap();
                    socket.shutdown().await.unwrap();
                }
            );
            assert!(attempt.is_err());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exit_requires_framed_udp_even_with_the_right_source_and_key() {
    timeout(LIMIT, async {
        let target = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let addr = target.local_addr().unwrap();
        let (exit, relay) = fixture(Method::default()).await;
        let task = tokio::spawn(relay.serve(exit_route(Some(addr))));
        let client = ProxySocket::connect(
            Context::new_shared(ServerType::Local),
            &exit.server_config().unwrap(),
        )
        .await
        .unwrap();
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = getrandom::u64().unwrap();
        // Only the valid request may consume this packet number.
        for (outer, data) in [
            (addr, b"direct".to_vec()),
            (EXIT_ADDR, vec![1; HEADER_LEN - 1]),
            (EXIT_ADDR, framed(Frame::Reply, addr, b"wrong type")),
            (EXIT_ADDR, framed(Frame::Request, addr, b"right")),
        ] {
            client
                .send_with_ctrl(&Address::SocketAddress(outer), &ctrl, &data)
                .await
                .unwrap();
        }
        let mut buf = vec![0; 65536];
        let (n, peer) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"right");
        target.send_to(b"reply", peer).await.unwrap();
        let (n, source, _, _) = client.recv_with_ctrl(&mut buf).await.unwrap();
        assert_eq!(source, Address::SocketAddress(EXIT_ADDR));
        assert_eq!(&buf[..n], framed(Frame::Reply, addr, b"reply"));
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_exit_key_and_unavailable_exit_never_fall_back_to_direct_tcp() {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionRefused, ConnectionReset, Other, UnexpectedEof,
    };

    timeout(LIMIT, async {
        let target = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let addr = target.local_addr().unwrap();
        let (entry, relay) = fixture(Method::default()).await;
        let config = entry.server_config().unwrap();
        let (exit, mock) = fixture(Method::default()).await;
        let wrong = Endpoint::generate(LOCAL, exit.port).unwrap();
        let exit_config = exit.server_config().unwrap();
        assert!(wrong.server_config().unwrap().key() != exit_config.key());
        let no_direct = async |_| -> io::Result<TcpStream> { panic!("entry attempted DIRECT") };
        for (peer, wrong_key) in [(&wrong, true), (&exit, false)] {
            let route = entry_route(peer, Some(addr));
            for dest in [PROBE_ADDR, addr] {
                let mut stream = ProxyClientStream::connect(
                    Context::new_shared(ServerType::Local),
                    &config,
                    dest,
                )
                .await
                .unwrap();
                stream.write_all(&[3; PROBE_LEN]).await.unwrap();
                let (incoming, _) = relay.tcp.accept().await.unwrap();
                if wrong_key {
                    let (result, _exit) = tokio::join!(
                        tcp::forward_with(incoming, route.clone(), tcp::connect_exit, no_direct),
                        async {
                            let (mut socket, _) = mock.tcp.accept().await.unwrap();
                            assert_eq!(socket.handshake().await.unwrap_err().kind(), Other);
                            // Send FIN and hold the read half open until entry observes EOF.
                            socket.shutdown().await.unwrap();
                            socket
                        }
                    );
                    assert_eq!(result.unwrap_err().kind(), UnexpectedEof);
                } else {
                    // A bound, non-listening socket need not refuse a SYN promptly.
                    let mut attempted = false;
                    let refuse = async |_, upstream: &ServerConfig, requested| {
                        assert_eq!(upstream.addr(), exit_config.addr());
                        assert_eq!(requested, dest);
                        attempted = true;
                        Err(ConnectionRefused.into())
                    };
                    let result = tcp::forward_with(incoming, route.clone(), refuse, no_direct).await;
                    assert!(attempted);
                    assert_eq!(result.unwrap_err().kind(), ConnectionRefused);
                }
                match stream.read(&mut [0]).await {
                    Ok(n) => assert_eq!(n, 0),
                    Err(e) => assert!(matches!(e.kind(), ConnectionReset | ConnectionAborted)),
                }
            }
        }
        assert!(
            matches!(target.into_std().unwrap().accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn entry_checks_udp_destinations_session_ids_and_replay_on_each_leg() {
    timeout(LIMIT, async {
        let target = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let addr = target.local_addr().unwrap();
        let (entry, relay) = fixture(Method::Aes128Gcm).await;
        let (exit, mock) = fixture(Method::ChaCha20Poly1305).await;
        let task = tokio::spawn(relay.serve(entry_route(&exit, Some(addr))));
        let client = ProxySocket::connect(Context::new_shared(ServerType::Local), &entry.server_config().unwrap()).await.unwrap();
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = getrandom::u64().unwrap();
        let probe = Address::SocketAddress(PROBE_ADDR);
        let service = Address::SocketAddress(addr);
        let other = Address::SocketAddress((LOCAL, 1).into());
        let name = Address::DomainNameAddress("localhost".into(), 1);
        let challenge = [4; PROBE_LEN];
        for (id, destination, body) in [
            (0, &probe, &challenge[..]),
            (0, &probe, &challenge[..]), // replay
            (1, &probe, b"short"),
            (2, &other, b"blocked"),
            (3, &name, b"blocked"),
            (u64::MAX, &service, b"overflow"),
            (4, &service, b"allowed"),
        ] {
            ctrl.packet_id = id;
            client.send_with_ctrl(destination, &ctrl, body).await.unwrap();
        }

        // Reading the second datagram is a barrier. A cannot satisfy either
        // request locally, including the readiness challenge.
        let mut buf = vec![0; 65536];
        let (n, peer, dest, _, first) = mock.udp.recv_from_with_ctrl(&mut buf).await.unwrap();
        let control = Address::SocketAddress(EXIT_ADDR);
        assert_eq!(dest, control);
        assert_eq!(&buf[..n], framed(Frame::Request, PROBE_ADDR, &challenge));
        let first = first.unwrap();
        assert_ne!(first.client_session_id, ctrl.client_session_id);
        let (n, again, dest, _, second) = mock.udp.recv_from_with_ctrl(&mut buf).await.unwrap();
        assert_eq!(again, peer);
        assert_eq!(dest, control);
        assert_eq!(&buf[..n], framed(Frame::Request, addr, b"allowed"));
        let second = second.unwrap();
        assert_eq!(first.client_session_id, second.client_session_id);
        assert_eq!(first.packet_id + 1, second.packet_id);
        assert!(matches!(target.try_recv_from(&mut buf), Err(e) if e.kind() == io::ErrorKind::WouldBlock));

        let id = first.client_session_id;
        let server = if id == 10 { 11 } else { 10 };
        let mut bad = UdpSocketControlData::default();
        bad.client_session_id = id;
        bad.server_session_id = server;
        // A direct peer with the same key, a request reflected as a reply
        // and a short control header must never reach the desktop.
        for (source, body) in [
            (&service, b"direct".to_vec()),
            (&control, framed(Frame::Request, addr, b"wrong type")),
            (&control, vec![0x81; HEADER_LEN - 1]),
        ] {
            mock.udp.send_to_with_ctrl(peer, source, &bad, &body).await.unwrap();
            bad.packet_id += 1;
        }
        for (client_id, server_id, packet, source, body) in [
            (id.wrapping_add(1), server, 0, &service, &b"wrong client"[..]),
            (id, 0, 1, &service, b"no server"),
            (id, id, 2, &service, b"same server"),
            (id, 12, 3, &other, b"wrong source"),
            (id, 12, 4, &name, b"name"),
            (id, 12, 5, &probe, b"short"),
            (id, server, 10000, &probe, &challenge),
            (id, server, 10000, &probe, &challenge), // replay
            (id, 12, 6, &service, b"changed server"),
            (id, server, 7, &service, b"stale"),
            (id, server, u64::MAX, &service, b"overflow"),
            (id, server, 9999, &service, b"out of order"),
        ] {
            let mut reply = UdpSocketControlData::default();
            reply.client_session_id = client_id;
            reply.server_session_id = server_id;
            reply.packet_id = packet;
            if let Address::SocketAddress(source) = source {
                let data = framed(Frame::Reply, *source, body);
                mock.udp.send_to_with_ctrl(peer, &control, &reply, &data).await.unwrap();
            } else {
                mock.udp.send_to_with_ctrl(peer, source, &reply, body).await.unwrap();
            }
        }
        let mut previous = None;
        for (expected, body) in [(&probe, &challenge[..]), (&service, b"out of order")] {
            let (n, source, _, reply) = client.recv_with_ctrl(&mut buf).await.unwrap();
            assert_eq!(source, *expected);
            assert_eq!(&buf[..n], body);
            let reply = reply.unwrap();
            assert_eq!(reply.client_session_id, ctrl.client_session_id);
            assert_ne!(reply.server_session_id, server);
            if let Some((server_id, packet)) = previous {
                assert_eq!(reply.server_session_id, server_id);
                assert_eq!(reply.packet_id, packet + 1);
            }
            previous = Some((reply.server_session_id, reply.packet_id));
        }
        task.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn failed_udp_authentication_at_exit_cannot_deliver_directly() {
    use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
    timeout(LIMIT, async {
        let target = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let addr = target.local_addr().unwrap();
        let (entry, relay) = fixture(Method::default()).await;
        let (exit, mock) = fixture(Method::default()).await;
        let wrong = Endpoint::generate(LOCAL, exit.port).unwrap();
        let task = tokio::spawn(relay.serve(entry_route(&wrong, Some(addr))));
        let client = ProxySocket::connect(Context::new_shared(ServerType::Local), &entry.server_config().unwrap()).await.unwrap();
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = getrandom::u64().unwrap();
        let mut buf = vec![0; 65536];
        for dest in [addr, PROBE_ADDR] {
            client.send_with_ctrl(&Address::SocketAddress(dest), &ctrl, &[1; PROBE_LEN]).await.unwrap();
            ctrl.packet_id += 1;
            assert!(matches!(mock.udp.recv_from_with_ctrl(&mut buf).await, Err(ProxySocketError::ProtocolErrorWithPeer(_, _))));
        }
        assert!(matches!(target.into_std().unwrap().recv_from(&mut buf), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        task.abort();
    }).await.unwrap();
}
