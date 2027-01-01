use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    time::Duration,
};

use secrecy::ExposeSecret;
use shadowsocks::{
    ProxyListener, ProxySocket,
    relay::{socks5::Address, udprelay::options::UdpSocketControlData},
};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixDatagram,
    time::timeout,
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN};

use super::*;

const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 31000);
const REMOTE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 55), 53);
const QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x00\x00\x01\x00\x01";

#[test]
fn dns_session_drains_before_replacing_its_id_pool() {
    let now = tokio::time::Instant::now();
    let mut pending = dns::Pending::default();
    let mut ids = std::collections::HashSet::new();
    let mut latest = QUERY.to_vec();
    for _ in 0..32768 {
        latest.copy_from_slice(QUERY);
        pending.query(CLIENT, &mut latest, now).unwrap();
        assert!(ids.insert([latest[0], latest[1]]));
        latest[2] |= 0x80;
        if !pending.retiring() {
            assert_eq!(pending.answer(&mut latest, now), Some(CLIENT));
        }
    }
    assert!(pending.retiring());
    assert!(pending.query(CLIENT, &mut QUERY.to_vec(), now).is_none());
    assert!(pending.last_expiry().unwrap() > now);
    assert_eq!(pending.answer(&mut latest, now), Some(CLIENT));
    assert!(pending.last_expiry().is_none());
}

#[test]
fn dns_shares_a_resolver_without_mixing_clients_or_reusing_ids() {
    let now = tokio::time::Instant::now();
    let mut pending = dns::Pending::default();
    let mut responses = Vec::new();
    for port in 1024..1024 + dns::MAX_PENDING as u16 {
        let client = SocketAddrV4::new(*CLIENT.ip(), port);
        let frame = packet::datagram(client, REMOTE, QUERY).unwrap();
        let (key, _, body) = packet::decode(&frame).unwrap();
        assert!(udp::Route::new(key, body) == udp::Route::Resolver(REMOTE));
        let mut reply = body.to_vec();
        pending.query(client, &mut reply, now).unwrap();
        reply[2] |= 0x80;
        responses.push((client, reply));
    }
    assert!(pending.query(CLIENT, &mut QUERY.to_vec(), now).is_none());
    for (client, mut reply) in responses.into_iter().rev() {
        let mut duplicate = reply.clone();
        let mut wrong = reply.clone();
        wrong[13] = b'x';
        assert!(pending.answer(&mut wrong, now).is_none());
        assert_eq!(pending.answer(&mut reply, now), Some(client));
        assert_eq!(reply[..2], QUERY[..2]);
        assert!(pending.answer(&mut duplicate, now).is_none());
    }
    let mut expired = QUERY.to_vec();
    pending.query(CLIENT, &mut expired, now).unwrap();
    expired[2] |= 0x80;
    let later = now + Duration::from_secs(11);
    assert!(pending.answer(&mut expired, later).is_none());
    let mut next = QUERY.to_vec();
    pending.query(CLIENT, &mut next, later).unwrap();
    assert_ne!(expired[..2], next[..2]);
    assert!(pending.answer(&mut expired, later).is_none());
}

fn settings(endpoint: &Endpoint, legacy: bool) -> String {
    let mut json = serde_json::json!({
        "format": "waymesh-client/v1",
        "server": endpoint.server,
        "port": endpoint.port,
        "key": endpoint.key.expose_secret()
    });
    if legacy {
        assert_eq!(endpoint.method, Method::Aes256Gcm);
    } else {
        json["format"] = "waymesh-client/v2".into();
        json["method"] = serde_json::to_value(endpoint.method).unwrap();
    }
    json.to_string()
}

async fn udp_relay() -> (ProxySocket<shadowsocks::net::UdpSocket>, Arc<Relay>) {
    let endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 1024).unwrap();
    let mut config = endpoint.server_config().unwrap();
    config.set_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let udp = ProxySocket::bind(Context::new_shared(ServerType::Server), &config)
        .await
        .unwrap();
    config.set_addr(udp.local_addr().unwrap());
    let relay = Arc::new(Relay {
        context: Context::new_shared(ServerType::Local),
        config,
    });
    (udp, relay)
}

#[tokio::test]
async fn dns_reuses_one_encrypted_session_even_when_udp_is_full() {
    timeout(Duration::from_secs(10), async {
        let (udp, relay) = udp_relay().await;
        let (app, tun) = UnixDatagram::pair().unwrap();
        let device = ffi::register(ffi::duplicate(tun.as_raw_fd()).unwrap()).unwrap();
        let (output, mut responses) = mpsc::channel(16);
        let task = tokio::spawn(async move { dispatch(&device, relay, output).await });
        let mut buf = vec![0; 65536];
        let quic = SocketAddrV4::new(*REMOTE.ip(), 443);
        for port in 1024..1024 + MAX_UDP as u16 {
            let client = SocketAddrV4::new(*CLIENT.ip(), port);
            app.send(&packet::datagram(client, quic, b"opaque").unwrap())
                .await
                .unwrap();
            let (_, _, addr, _, _) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
            assert_eq!(addr, Address::SocketAddress(quic.into()));
        }

        let mut session = None;
        for i in 0..96u16 {
            let client = SocketAddrV4::new(*CLIENT.ip(), 2000 + i);
            app.send(&packet::datagram(client, REMOTE, QUERY).unwrap())
                .await
                .unwrap();
            let (n, peer, addr, _, ctrl) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
            assert_eq!(addr, Address::SocketAddress(REMOTE.into()));
            let id = ctrl.unwrap().client_session_id;
            assert_eq!(*session.get_or_insert(id), id);
            let mut reply = UdpSocketControlData::default();
            reply.client_session_id = id;
            reply.server_session_id = !id;
            reply.packet_id = u64::from(i) * 2;
            buf[2] |= 0x80;
            // Same ID and question, authenticated but from another resolver.
            let wrong = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 56), 53);
            buf[3] = 3;
            udp.send_to_with_ctrl(
                peer,
                &Address::SocketAddress(wrong.into()),
                &reply,
                &buf[..n],
            )
            .await
            .unwrap();
            buf[3] = 0;
            reply.packet_id += 1;
            udp.send_to_with_ctrl(peer, &addr, &reply, &buf[..n])
                .await
                .unwrap();
            let frame = responses.recv().await.unwrap();
            let (flow, _, body) = packet::decode(&frame).unwrap();
            assert_eq!(flow.source, REMOTE);
            assert_eq!(flow.target, client);
            assert_eq!(body[..4], [0x12, 0x34, 0x81, 0]);
        }
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_recovers_from_relay_restart_without_accepting_stale_replies() {
    timeout(Duration::from_secs(5), async {
        for port in [53, 443] {
            let target = SocketAddrV4::new(*REMOTE.ip(), port);
            let key = Flow {
                source: CLIENT,
                target,
                tcp: false,
            };
            let (udp, relay) = udp_relay().await;
            let mut other = relay.config.clone();
            other.set_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
            let other = ProxySocket::bind(Context::new_shared(ServerType::Server), &other)
                .await
                .unwrap();
            let (tx, rx) = mpsc::channel(1);
            let (output, mut responses) = mpsc::channel(16);
            let task = tokio::spawn(udp::run(udp::Route::new(key, QUERY), rx, output, relay));
            let addr = Address::SocketAddress(target.into());
            let query = async || {
                tx.send((CLIENT, QUERY.to_vec())).await.unwrap();
                let mut buf = vec![0; 65536];
                let (n, peer, to, _, ctrl) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
                assert_eq!(to, addr);
                buf.truncate(n);
                buf[2] |= 0x80;
                (peer, ctrl.unwrap(), buf)
            };
            let mut expect = async |code| {
                let frame = responses.recv().await.unwrap();
                let (flow, _, body) = packet::decode(&frame).unwrap();
                assert_eq!((flow.source, flow.target), (target, CLIENT));
                assert_eq!(body[..4], [0x12, 0x34, 0x81, code]);
            };

            let (peer, mut original, body) = query().await;
            let id = original.client_session_id;
            original.server_session_id = !id;
            udp.send_to_with_ctrl(peer, &addr, &original, &body)
                .await
                .unwrap();
            expect(0).await;

            // A different server ID with the wrong peer, source or client must
            // neither deliver the payload nor force a new association.
            let (_, request, mut body) = query().await;
            assert_eq!(request.client_session_id, id);
            body[3] = 3;
            let mut changed = original.clone();
            changed.server_session_id = id ^ 8;
            other
                .send_to_with_ctrl(peer, &addr, &changed, &body)
                .await
                .unwrap();
            changed.server_session_id = id ^ 1;
            udp.send_to_with_ctrl(peer, &Address::SocketAddress(PROBE_ADDR), &changed, &body)
                .await
                .unwrap();
            changed.client_session_id = id ^ 2;
            changed.packet_id = 1;
            udp.send_to_with_ctrl(peer, &addr, &changed, &body)
                .await
                .unwrap();
            original.packet_id = 1;
            body[3] = 1;
            udp.send_to_with_ctrl(peer, &addr, &original, &body)
                .await
                .unwrap();
            expect(1).await;

            // Same relay address, new server session starting at packet zero.
            // This otherwise valid answer must not reach the device.
            let (_, request, mut stale) = query().await;
            assert_eq!(request.client_session_id, id);
            changed.client_session_id = id;
            changed.server_session_id = id ^ 4;
            changed.packet_id = 0;
            stale[3] = 3;
            udp.send_to_with_ctrl(peer, &addr, &changed, &stale)
                .await
                .unwrap();

            // Keep traffic flowing. A request can race the restart datagram.
            let (peer, mut fresh, mut body) = loop {
                let next = query().await;
                if next.1.client_session_id != id {
                    break next;
                }
                assert!(next.1.packet_id < dns::MAX_PENDING as u64);
            };
            assert_eq!(fresh.packet_id, 0);
            fresh.server_session_id = !fresh.client_session_id;
            // Replay the triggering packet at the new socket before pinning.
            udp.send_to_with_ctrl(peer, &addr, &changed, &stale)
                .await
                .unwrap();
            body[3] = 2;
            for _ in 0..2 {
                udp.send_to_with_ctrl(peer, &addr, &fresh, &body)
                    .await
                    .unwrap();
            }
            expect(2).await;
            let (_, request, body) = query().await;
            assert_eq!(request.client_session_id, fresh.client_session_id);
            fresh.packet_id = 1;
            udp.send_to_with_ctrl(peer, &addr, &fresh, &body)
                .await
                .unwrap();
            expect(0).await;
            drop(tx);
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn profile_is_strict() {
    let source = Endpoint::generate(Ipv4Addr::new(192, 0, 2, 9), 13000).unwrap();
    let json = settings(&source, true);
    let legacy = profile(json.as_bytes()).unwrap();
    assert_eq!(legacy.method, Method::Aes256Gcm);
    assert!(profile(json.replace('/', "\\/").as_bytes()).is_some());
    for bad in [
        format!(
            r#"["waymesh-client/v1","192.0.2.9",13000,"{}"]"#,
            source.key.expose_secret()
        ),
        json.replace("\"waymesh-client/v1\"", "0"),
        json.replace("\"waymesh-client/v1\"", r#"{"waymesh-client/v1":null}"#),
        json.replace("client/v1", "client/v2"),
        json.replace("192.0.2.9", "localhost"),
        json.replace("192.0.2.9", "::1"),
        json.replace("192.0.2.9", "192.00.2.9"),
        json.replace("192.0.2.9", "0.1.2.3"),
        json.replace("192.0.2.9", "240.1.2.3"),
        json.replace("\"192.0.2.9\"", "[192,0,2,9]"),
        json.replace("13000", "1023"),
        json.replace("13000", "13000.0"),
        json.replace('}', ",\"port\":13000}"),
        json.replace('}', ",\"direct\":true}"),
        json.replace('}', ",\"method\":null}"),
        json.replace(source.key.expose_secret(), &format!("{}=", "A".repeat(43))),
        json.replace('=', ""),
        format!("{json}{}", " ".repeat(MAX_PROFILE)),
    ] {
        assert!(profile(bad.as_bytes()).is_none());
    }
}

#[test]
fn v2_requires_one_supported_method_and_a_matching_key() {
    for method in Method::ALL {
        let server = Ipv4Addr::new(192, 0, 2, 9);
        let source = Endpoint::generate_with_method(server, 12345, method).unwrap();
        let json = settings(&source, false);
        let parsed = profile(json.as_bytes()).unwrap();
        assert_eq!(parsed.method, method);
        assert!(parsed.key.expose_secret() == source.key.expose_secret());
        let name = serde_json::to_string(&method).unwrap();
        let (other, zero) = if method == Method::Aes128Gcm {
            (Method::Aes256Gcm, format!("{}==", "A".repeat(22)))
        } else {
            (Method::Aes128Gcm, format!("{}=", "A".repeat(43)))
        };
        let wrong = Endpoint::generate_with_method(server, 12345, other).unwrap();
        for bad in [
            json.replace("client/v2", "client/v1"),
            json.replace("client/v2", "client/v3"),
            json.replace(&name, "null"),
            json.replace(&name, "1"),
            json.replace(&name, &format!("{{{name}:null}}")),
            json.replace(&name, "\"aes-256-gcm\""),
            json.replace(&name, &name.to_uppercase()),
            json.replace('}', &format!(",\"method\":{name}}}")),
            json.replace('}', ",\"format\":\"waymesh-client/v1\"}"),
            json.replace('}', ",\"extra\":false}"),
            json.replace(source.key.expose_secret(), wrong.key.expose_secret()),
            json.replace(source.key.expose_secret(), &zero),
        ] {
            assert!(profile(bad.as_bytes()).is_none());
        }
    }
}

#[test]
fn drops_corrupt_or_unsupported_packets() {
    let frame = packet::datagram(CLIENT, REMOTE, b"hello").unwrap();
    assert!(packet::decode(&frame).is_some());
    for len in 0..frame.len() {
        assert!(packet::decode(&frame[..len]).is_none());
    }
    let mut damaged = frame.clone();
    damaged[28] ^= 0x80;
    assert!(packet::decode(&damaged).is_none());
    let mut fragment = Ipv4Packet::new_unchecked(frame.clone());
    fragment.set_more_frags(true);
    fragment.fill_checksum();
    assert!(packet::decode(fragment.as_ref()).is_none());
    fragment.set_more_frags(false);
    fragment.set_next_header(IpProtocol::Icmp);
    fragment.fill_checksum();
    assert!(packet::decode(fragment.as_ref()).is_none());
    let mut ipv6 = [0; 48];
    ipv6[0] = 0x60;
    assert!(packet::decode(&ipv6).is_none());
    assert!(packet::datagram(CLIENT, REMOTE, &[0; packet::MTU - 27]).is_none());
}

fn tcp_frame(ack: Option<TcpSeqNumber>, data: &[u8]) -> Packet {
    let tcp = TcpRepr {
        src_port: CLIENT.port(),
        dst_port: REMOTE.port(),
        control: if ack.is_none() {
            TcpControl::Syn
        } else {
            TcpControl::None
        },
        seq_number: TcpSeqNumber(if ack.is_some() { 101 } else { 100 }),
        ack_number: ack,
        window_len: 32768,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: data,
    };
    let ip = Ipv4Repr {
        src_addr: *CLIENT.ip(),
        dst_addr: *REMOTE.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let caps = ChecksumCapabilities::default();
    let mut frame = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut frame[..]);
    ip.emit(&mut packet, &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(packet.payload_mut()),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        &caps,
    );
    frame
}

async fn tcp_reply<'a>(app: &UnixDatagram, buf: &'a mut [u8]) -> TcpRepr<'a> {
    let n = app.recv(buf).await.unwrap();
    let frame = &buf[..n];
    let (key, _, _) = packet::decode(frame).unwrap();
    assert!(key.tcp);
    assert_eq!(key.source, REMOTE);
    assert_eq!(key.target, CLIENT);
    let ip = Ipv4Packet::new_checked(frame).unwrap();
    TcpRepr::parse(
        &TcpPacket::new_checked(ip.payload()).unwrap(),
        &ip.src_addr().into(),
        &ip.dst_addr().into(),
        &ChecksumCapabilities::default(),
    )
    .unwrap()
}

async fn wait_status(expected: i32) {
    while ffi::waymesh_status() == STARTING {
        tokio::task::yield_now().await;
    }
    assert_eq!(ffi::waymesh_status(), expected);
}

// Only the encrypted wire listeners bind loopback sockets. No connection
// to the synthetic documentation address is ever made by either side.
#[tokio::test]
async fn native_session_probes_and_proxies_raw_packets_for_all_methods() {
    // The FFI owns a singleton. Exercise each profile sequentially.
    native_session(Method::Aes256Gcm, true).await;
    for method in Method::ALL {
        native_session(method, false).await;
    }
}

async fn native_session(method: Method, legacy: bool) {
    timeout(Duration::from_secs(10), async {
        let local = Ipv4Addr::LOCALHOST;
        let mut endpoint = Endpoint::generate_with_method(local, 1024, method).unwrap();
        let mut config = endpoint.server_config().unwrap();
        config.set_addr(SocketAddr::from((local, 0)));
        let context = Context::new_shared(ServerType::Server);
        let tcp = ProxyListener::bind(context.clone(), &config).await.unwrap();
        endpoint.port = tcp.local_addr().unwrap().port();
        let udp = ProxySocket::bind(context, &endpoint.server_config().unwrap())
            .await
            .unwrap();

        // A live listener with a different key must never admit a packet.
        let wrong = settings(
            &Endpoint::generate_with_method(local, endpoint.port, method).unwrap(),
            legacy,
        );
        let (_app, tun) = UnixDatagram::pair().unwrap();
        assert_eq!(ffi::start_via_abi(tun.as_raw_fd(), wrong.as_bytes()), 0);
        let (mut rejected, _) = tcp.accept().await.unwrap();
        assert!(rejected.handshake().await.is_err());
        drop(rejected);
        assert!(udp.recv_from_with_ctrl(&mut [0; 4096]).await.is_err());
        wait_status(PROBE_FAILED).await;
        ffi::waymesh_stop();

        let tcp_relay = tokio::spawn(async move {
            let (mut probe, _) = tcp.accept().await.unwrap();
            assert_eq!(
                probe.handshake().await.unwrap(),
                Address::SocketAddress(PROBE_ADDR)
            );
            let mut challenge = [0; PROBE_LEN];
            probe.read_exact(&mut challenge).await.unwrap();
            probe.write_all(&challenge).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            assert_eq!(
                stream.handshake().await.unwrap(),
                Address::SocketAddress(REMOTE.into())
            );
            let mut req = [0; 4];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        let udp_relay = tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            for target in [PROBE_ADDR, REMOTE.into()] {
                let (n, peer, addr, _, request) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
                assert_eq!(addr, Address::SocketAddress(target));
                let request = request.unwrap();
                let mut reply = UdpSocketControlData::default();
                reply.client_session_id = request.client_session_id;
                reply.server_session_id = !request.client_session_id;
                if target == PROBE_ADDR {
                    assert_eq!(n, PROBE_LEN);
                    udp.send_to_with_ctrl(peer, &addr, &reply, &buf[..n])
                        .await
                        .unwrap();
                } else {
                    assert_eq!(&buf[..n], b"query");
                    // Authenticated but wrong source, then valid, then duplicate.
                    udp.send_to_with_ctrl(
                        peer,
                        &Address::SocketAddress(PROBE_ADDR),
                        &reply,
                        b"wrong",
                    )
                    .await
                    .unwrap();
                    reply.packet_id = 1;
                    for _ in 0..2 {
                        udp.send_to_with_ctrl(peer, &addr, &reply, b"answer")
                            .await
                            .unwrap();
                    }
                    reply.packet_id = 2;
                    udp.send_to_with_ctrl(peer, &addr, &reply, b"next")
                        .await
                        .unwrap();
                }
            }
        });

        let (app, tun) = UnixDatagram::pair().unwrap();
        let json = settings(&endpoint, legacy);
        assert_eq!(ffi::start_via_abi(-1, json.as_bytes()), INVALID_FD);
        assert_eq!(ffi::start_via_abi(tun.as_raw_fd(), b"{}"), INVALID_PROFILE);
        assert_eq!(ffi::start_via_abi(tun.as_raw_fd(), json.as_bytes()), 0);
        assert_eq!(ffi::start_via_abi(tun.as_raw_fd(), json.as_bytes()), BUSY);
        drop(tun);
        wait_status(ONLINE).await;

        let mut buf = vec![0; packet::MTU];
        app.send(&packet::datagram(CLIENT, REMOTE, b"query").unwrap())
            .await
            .unwrap();
        let n = app.recv(&mut buf).await.unwrap();
        let (reply, _, data) = packet::decode(&buf[..n]).unwrap();
        assert_eq!(reply.source, REMOTE);
        assert_eq!(reply.target, CLIENT);
        assert_eq!(data, b"answer");
        udp_relay.await.unwrap();
        let n = app.recv(&mut buf).await.unwrap();
        assert_eq!(packet::decode(&buf[..n]).unwrap().2, b"next");

        app.send(&tcp_frame(None, &[])).await.unwrap();
        let syn_ack = tcp_reply(&app, &mut buf).await;
        assert_eq!(syn_ack.control, TcpControl::Syn);
        assert_eq!(syn_ack.ack_number, Some(TcpSeqNumber(101)));
        let ack = Some(syn_ack.seq_number + 1);
        app.send(&tcp_frame(ack, &[])).await.unwrap();
        app.send(&tcp_frame(ack, b"ping")).await.unwrap();
        loop {
            let reply = tcp_reply(&app, &mut buf).await;
            assert_ne!(reply.control, TcpControl::Rst);
            if !reply.payload.is_empty() {
                assert_eq!(reply.payload, b"pong");
                break;
            }
        }
        tcp_relay.await.unwrap();
        ffi::waymesh_stop();
        ffi::waymesh_stop();
        assert_eq!(ffi::waymesh_status(), STOPPED);

        // Both listeners have been dropped. The session must stay offline.
        let (_app, tun) = UnixDatagram::pair().unwrap();
        assert_eq!(ffi::start_via_abi(tun.as_raw_fd(), json.as_bytes()), 0);
        wait_status(PROBE_FAILED).await;
        ffi::waymesh_stop();
    })
    .await
    .unwrap();
}
