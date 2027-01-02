use super::*;
use tokio::io::duplex;

#[cfg(target_os = "linux")]
#[path = "../../../tunnel/tests/support/mod.rs"]
mod support;

fn ss(endpoint: &ChannelEndpoint) -> &Endpoint {
    let ChannelEndpoint::Shadowsocks(ss) = endpoint else {
        panic!("expected Shadowsocks")
    };
    ss
}

fn ss_mut(endpoint: &mut ChannelEndpoint) -> &mut Endpoint {
    let ChannelEndpoint::Shadowsocks(ss) = endpoint else {
        panic!("expected Shadowsocks")
    };
    ss
}

fn vless(port: u16) -> ClientConfig {
    managed(Protocol::Vless, port)
}

fn managed(protocol: Protocol, port: u16) -> ClientConfig {
    let addr = (Ipv4Addr::new(192, 0, 2, 10), port).into();
    waymesh_engine::generate_pair_for(protocol, addr, addr)
        .unwrap()
        .0
}

fn fixture() -> Request {
    Request {
        mode: PoolMode::Priority,
        endpoints: vec![
            Endpoint::new(
                Ipv4Addr::new(192, 0, 2, 10),
                12345,
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            )
            .unwrap()
            .into(),
        ],
    }
}

fn pool() -> Request {
    let mut request = fixture();
    for index in 1..MAX_ENDPOINTS {
        request.endpoints.push(
            Endpoint::generate_with_method(
                ss(&request.endpoints[0]).server,
                12345 + index as u16,
                Method::ALL[index % Method::ALL.len()],
            )
            .unwrap()
            .into(),
        );
    }
    request
}

fn status() -> PoolStatus {
    PoolStatus {
        active: Some(0),
        healthy_mask: 1,
        latency_ms: Some(20),
        switches: 0,
    }
}

#[tokio::test]
async fn versioned_frame_requires_exact_key_for_each_method() {
    for (method, tag, len) in [
        (Method::Aes256Gcm, 1, 44),
        (Method::Aes128Gcm, 2, 24),
        (Method::ChaCha20Poly1305, 3, 44),
    ] {
        assert!(Method::ALL.contains(&method));
        let mut request = fixture();
        request.endpoints[0] =
            Endpoint::generate_with_method(ss(&request.endpoints[0]).server, 12345, method)
                .unwrap()
                .into();
        let wire = encode(&request).unwrap();
        assert_eq!(wire.len(), HEADER + RECORD + len + 1);
        assert_eq!(wire[HEADER + 6], tag);
        let decoded = receive(&mut &wire[..]).await.unwrap();
        assert_eq!(ss(&decoded.endpoints[0]).method, method);
        assert!(
            ss(&decoded.endpoints[0]).key.expose_secret()
                == ss(&request.endpoints[0]).key.expose_secret()
        );
        for code in (0..=14).chain([255]) {
            // Codes 1 and 3 share the same 32-byte key format. Only an
            // authenticated relay exchange can establish the matching cipher.
            if code == tag || matches!((tag, code), (1, 3) | (3, 1)) {
                continue;
            }
            let mut bad = wire.clone();
            bad[HEADER + 6] = code;
            assert!(matches!(receive(&mut &bad[..]).await, Err(Error::Pipe)));
        }
        ss_mut(&mut request.endpoints[0]).method = if len == 24 {
            Method::Aes256Gcm
        } else {
            Method::Aes128Gcm
        };
        assert!(encode(&request).is_err());
    }
}

#[tokio::test]
async fn pool_is_ordered_bounded_and_validated_in_both_directions() {
    for mode in [PoolMode::Quality, PoolMode::Priority, PoolMode::RoundRobin] {
        let mut request = pool();
        request.mode = mode;
        let wire = encode(&request).unwrap();
        assert!(wire.len() <= 313);
        let decoded = receive(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded.mode, mode);
        assert_eq!(decoded.endpoints.len(), MAX_ENDPOINTS);
        for (a, b) in decoded.endpoints.iter().zip(request.endpoints) {
            let (a, b) = (ss(a), ss(&b));
            assert_eq!(a.method, b.method);
            assert_eq!(a.server, b.server);
            assert_eq!(a.port, b.port);
            assert!(a.key.expose_secret() == b.key.expose_secret());
        }
    }
    let wire = encode(&pool()).unwrap();
    for n in 0..wire.len() {
        assert!(receive(&mut &wire[..n]).await.is_err());
    }
    let second = HEADER + RECORD + 44;
    for (index, value) in [
        (0, 0),
        (3, b'2'),
        (3, b'3'),
        (4, 0),
        (4, 4),
        (5, 0),
        (5, 1),
        (5, MAX_ENDPOINTS as u8 + 1),
        (HEADER, 127),
        (HEADER + 4, 0),
        (HEADER + 6, 0),
        (second + 5, wire[HEADER + 5]),
        (second + 6, 1),
        (second + 6, 255),
        (second + RECORD, 255),
        (wire.len() - 2, 0),
        (wire.len() - 1, 0),
    ] {
        let mut bad = wire.clone();
        bad[index] = value;
        assert!(receive(&mut &bad[..]).await.is_err());
    }
    let mut request = pool();
    request.endpoints.push(fixture().endpoints.remove(0));
    assert!(encode(&request).is_err());
    request.endpoints.remove(1);
    assert!(encode(&request).is_err());
    request.endpoints.pop();
    ss_mut(&mut request.endpoints[0]).server = Ipv4Addr::LOCALHOST;
    assert!(encode(&request).is_err());
    request.endpoints.clear();
    assert!(encode(&request).is_err());
}

#[tokio::test]
async fn vless_requires_matching_pin_canonical_json_and_a_bounded_frame() {
    let mut request = fixture();
    let config = vless(12345);
    request.endpoints.push(config.clone().into());
    assert!(encode(&request).is_err()); // same pair across protocols
    request.endpoints.remove(0);
    let wire = encode(&request).unwrap();
    assert_eq!(&wire[..4], b"WMW4");
    let len = HEADER + RECORD;
    let start = len + 2;
    assert_eq!(wire[len - 1], 4);
    let debug = format!("{:?}", request.endpoints);
    for private in [
        config.uuid.to_string(),
        config.endpoint.to_string(),
        config.ca_pem.clone(),
    ] {
        assert!(!debug.contains(&private));
    }
    for pos in [
        HEADER,
        HEADER + 5,
        len - 1,
        start,
        wire.len() - 2,
        wire.len() - 1,
    ] {
        let mut bad = wire.clone();
        bad[pos] ^= 0x7f;
        assert!(receive(&mut &bad[..]).await.is_err());
    }
    for n in [0, 1, MAX_CONFIG + 1, usize::from(u16::MAX)] {
        let mut bad = wire.clone();
        bad[len..start].copy_from_slice(&(n as u16).to_be_bytes());
        assert!(receive(&mut &bad[..]).await.is_err());
    }
    for prefix in [b" ".as_slice(), br#"{"direct":true,"#] {
        let mut bad = wire.clone();
        bad.splice(
            start..start + usize::from(prefix.len() > 1),
            prefix.iter().copied(),
        );
        let size = (bad.len() - start - 1) as u16;
        bad[len..start].copy_from_slice(&size.to_be_bytes());
        assert!(receive(&mut &bad[..]).await.is_err());
    }
    for n in [len, start, wire.len() - 2, wire.len() - 1] {
        assert!(receive(&mut &wire[..n]).await.is_err());
    }
    let mut all = pool();
    for (i, channel) in all.endpoints.iter_mut().enumerate() {
        *channel = vless(12000 + i as u16).into();
    }
    let wire = encode(&all).unwrap();
    assert!(wire.len() <= MAX_FRAME);
    let decoded = receive(&mut &wire[..]).await.unwrap();
    assert!(encode(&decoded).unwrap()[..] == wire[..]);
}

#[tokio::test]
async fn every_private_record_pins_protocol_destination_and_credential_shape() {
    for (protocol, method) in [
        (Protocol::Vless, 4),
        (Protocol::Trojan, 5),
        (Protocol::Vmess, 6),
        (Protocol::Hysteria2, 7),
        (Protocol::Tuic, 8),
        (Protocol::Anytls, 9),
        (Protocol::Sail, 10),
        (Protocol::Http, 11),
        (Protocol::Socks, 12),
        (Protocol::Wireguard, 13),
    ] {
        assert!(Protocol::ALL.contains(&protocol));
        let client = managed(protocol, 12345);
        let canonical = client.config_json().unwrap();
        let request = Request {
            mode: PoolMode::Quality,
            endpoints: vec![client.into()],
        };
        let wire = encode(&request).unwrap();
        let len = HEADER + RECORD;
        let start = len + 2;
        assert_eq!(wire[len - 1], method);
        assert!(wire[start..wire.len() - 1] == *canonical.expose_secret().as_bytes());
        let decoded = receive(&mut &wire[..]).await.unwrap();
        assert!(encode(&decoded).unwrap()[..] == wire[..]);
        for code in (0..=14).chain([255]).filter(|&code| code != method) {
            let mut bad = wire.clone();
            bad[len - 1] = code;
            assert!(matches!(receive(&mut &bad[..]).await, Err(Error::Pipe)));
        }
        let credential = match protocol {
            Protocol::Vless | Protocol::Vmess => r#""uuid":""#,
            Protocol::Wireguard => r#""private_key":""#,
            _ => r#""auth":""#,
        };
        let secret = canonical.expose_secret().find(credential).unwrap() + credential.len();
        for pos in [HEADER, HEADER + 5, start + secret] {
            let mut bad = wire.clone();
            bad[pos] = b'!';
            assert!(matches!(receive(&mut &bad[..]).await, Err(Error::Pipe)));
        }
    }
}

#[tokio::test]
async fn wireguard_peer_aliases_are_rejected_on_write_and_read() {
    let client = managed(Protocol::Wireguard, 12345);
    let mut alias = client.clone();
    alias.endpoint.set_port(12346);
    let request = |endpoints| Request {
        mode: PoolMode::Priority,
        endpoints,
    };
    let mut wire = encode(&request(vec![client.clone().into()])).unwrap();
    let second = encode(&request(vec![alias.clone().into()])).unwrap();
    assert!(matches!(
        encode(&request(vec![client.into(), alias.into()])),
        Err(Error::Pipe)
    ));
    wire[5] = 2;
    wire.pop();
    wire.extend_from_slice(&second[HEADER..]);
    assert!(matches!(receive(&mut &wire[..]).await, Err(Error::Pipe)));
}

#[tokio::test]
async fn stale_surplus_or_cancelled_input_does_not_launch() {
    for extra in [None, Some(99), Some(STOP)] {
        let (mut owner, peer) = duplex(512);
        owner.write_all(&encode(&pool()).unwrap()).await.unwrap();
        if let Some(byte) = extra {
            owner.write_u8(byte).await.unwrap();
        }
        owner.shutdown().await.unwrap();
        let result = serve(peer, |_, _, _, _| async { panic!("unexpected start") }).await;
        assert_eq!(result.is_ok(), extra == Some(STOP));
    }
}

#[tokio::test]
async fn failures_propagate_before_readiness_across_both_hops() {
    for (error, expected) in FAILURES.into_iter().zip(FAILURES) {
        let (owner, broker) = duplex(128);
        let (proxy, worker) = duplex(128);
        let (_stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (result, _, _) = tokio::join!(
            control(owner, pool(), shutdown, ready, watch::channel(None).0),
            serve(broker, |e, s, r, h| control(proxy, e, s, r, h)),
            serve(worker, |_, _, _, _| async move { Err(error) })
        );
        assert_eq!(result, Err(expected));
        assert!(signal.await.is_err());
    }
}

#[tokio::test]
async fn queued_stop_holds_the_pipe_until_completion_is_consumed() {
    let (mut owner, peer) = duplex(512);
    owner.write_all(&encode(&pool()).unwrap()).await.unwrap();
    owner.write_u8(STOP).await.unwrap();
    let session = serve(peer, |_, _, _, _| async { panic!("unexpected start") });
    tokio::pin!(session);
    tokio::select! {
        biased;
        result = &mut session => panic!("released pipe early: {result:?}"),
        code = owner.read_u8() => assert_eq!(code.unwrap(), DONE),
    }
    drop(owner);
    assert_eq!(session.await, Ok(()));
}

#[tokio::test]
async fn already_cancelled_request_cannot_send_key() {
    let (owner, mut peer) = duplex(128);
    let (stop, shutdown) = oneshot::channel();
    let (ready, _signal) = oneshot::channel();
    drop(stop);
    control(owner, pool(), shutdown, ready, watch::channel(None).0)
        .await
        .unwrap();
    assert!(peer.read_u8().await.is_err());
}

#[tokio::test]
async fn both_hops_preserve_initial_status_outage_switch_and_cleanup_error() {
    let ss_count = Method::ALL.len();
    for protocols in Protocol::ALL.chunks(MAX_ENDPOINTS - ss_count) {
        let mut mixed = pool();
        for (i, &protocol) in protocols.iter().enumerate() {
            mixed.endpoints[ss_count + i] = managed(protocol, 13000 + i as u16).into();
        }
        two_hops(mixed).await;
    }
}

async fn two_hops(mixed: Request) {
    let expected = encode(&mixed).unwrap();
    let (owner, broker) = duplex(16);
    let (proxy, worker) = duplex(16);
    let (stop, shutdown) = oneshot::channel();
    let (ready, signal) = oneshot::channel();
    let (reports, mut changes) = watch::channel(None);
    let (advance, mut steps) = tokio::sync::mpsc::channel(1);
    let lost = PoolStatus {
        active: None,
        healthy_mask: 0,
        latency_ms: None,
        switches: 0,
    };
    let backup = PoolStatus {
        active: Some(5),
        healthy_mask: 32,
        latency_ms: Some(5000),
        switches: 1,
    };
    let session = serve(worker, |request, shutdown, ready, reports| async move {
        assert_eq!(request.endpoints.len(), MAX_ENDPOINTS);
        assert!(encode(&request).unwrap()[..] == expected[..]);
        reports.send_replace(Some(status()));
        ready.send(()).unwrap();
        for update in [lost, backup] {
            steps.recv().await.unwrap();
            reports.send_replace(Some(update));
        }
        shutdown.await.unwrap();
        Err(Error::Cleanup)
    });
    let (client, bootstrap, worker, ()) = tokio::join!(
        control(owner, mixed, shutdown, ready, reports),
        serve(broker, |e, s, r, h| control(proxy, e, s, r, h)),
        session,
        async {
            signal.await.unwrap();
            assert_eq!(*changes.borrow_and_update(), Some(status()));
            for update in [lost, backup] {
                advance.send(()).await.unwrap();
                changes.changed().await.unwrap();
                assert_eq!(*changes.borrow_and_update(), Some(update));
            }
            stop.send(()).unwrap();
        }
    );
    for result in [client, bootstrap, worker] {
        assert_eq!(result, Err(Error::Cleanup));
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use support::Echo;
    use tokio::{sync::mpsc, task::JoinSet};

    // WMW4 must reject loopback. Use a documentation address on the wire and
    // map only that IP back to the fixture after comparing both entire frames.
    const PIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn map_ip(endpoint: &mut ChannelEndpoint, from: Ipv4Addr, to: Ipv4Addr) {
        assert!(endpoint.address().ip() == from);
        match endpoint {
            ChannelEndpoint::Shadowsocks(ss) => ss.server = to,
            ChannelEndpoint::Vless(client) => client.endpoint.set_ip(to.into()),
        }
    }

    #[tokio::test]
    async fn all_methods_carry_tcp_and_udp_over_packet_tun_after_both_ipc_hops() {
        for protocols in Protocol::ALL.chunks(MAX_ENDPOINTS - Method::ALL.len()) {
            let mut tasks = JoinSet::new();
            let (record, mut observed) = mpsc::channel(2 * Method::ALL.len());
            let mut endpoints = Vec::new();
            let mut servers = Vec::new();
            for method in Method::ALL {
                endpoints.push(support::ss(method, &mut tasks, record.clone()).await);
            }
            for &protocol in protocols {
                let (endpoint, server, _, guard) = support::relay(protocol).await;
                endpoints.push(endpoint);
                servers.push((server, guard));
            }
            let mut request = Request {
                endpoints,
                mode: PoolMode::RoundRobin,
            };
            assert!(matches!(encode(&request), Err(Error::Pipe)));
            for endpoint in &mut request.endpoints {
                map_ip(endpoint, Ipv4Addr::LOCALHOST, PIN);
            }
            timeout(Duration::from_secs(60), exercise(request))
                .await
                .expect("IPC or packet session stalled");
            for (index, method) in Method::ALL.into_iter().enumerate() {
                let marker = index as u8 + 1;
                let Echo::Udp(seen, data, _) = observed.try_recv().unwrap() else {
                    panic!("expected UDP before TCP");
                };
                assert_eq!((seen, data), (method, marker));
                assert_eq!(observed.try_recv().unwrap(), Echo::Tcp(method, marker));
            }
            assert!(observed.try_recv().is_err());
            assert!(tasks.try_join_next().is_none());
            tasks.shutdown().await;
            for (server, _guard) in servers {
                server.stop().await.unwrap();
            }
        }
    }

    // The test drives selection in order and reports a synthetic latency.
    // Automatic failover is exercised by the tunnel's pool and bridge tests.
    fn selected(index: u8) -> PoolStatus {
        PoolStatus {
            active: Some(index),
            healthy_mask: 1 << index,
            switches: index.into(),
            ..status()
        }
    }

    async fn exercise(request: Request) {
        let expected = encode(&request).unwrap();
        let count = request.endpoints.len() as u8;
        let (owner, broker) = duplex(16);
        let (proxy, worker) = duplex(16);
        let (stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (reports, mut changes) = watch::channel(None);
        let (advance, mut steps) = mpsc::channel(1);
        let bootstrap = serve(broker, |request, shutdown, ready, reports| {
            assert!(encode(&request).unwrap()[..] == expected[..]);
            control(proxy, request, shutdown, ready, reports)
        });
        let session = serve(worker, |request, shutdown, ready, reports| {
            assert!(encode(&request).unwrap()[..] == expected[..]);
            async move {
                let mut ready = Some(ready);
                for (i, mut endpoint) in request.endpoints.into_iter().enumerate() {
                    map_ip(&mut endpoint, PIN, Ipv4Addr::LOCALHOST);
                    let client = endpoint.start().await.unwrap();
                    let mut flow = client.attach_tun(1400, 8).await.unwrap();
                    timeout(
                        Duration::from_secs(5),
                        support::roundtrip(&mut flow, 31000 + i as u16, i as u8 + 1),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("missing UDP or TCP for {endpoint:?}"));
                    reports.send_replace(Some(selected(i as u8)));
                    if let Some(signal) = ready.take() {
                        signal.send(()).unwrap();
                    }
                    steps.recv().await.unwrap();
                    client.detach_tun().await.unwrap();
                    client.stop().await.unwrap();
                }
                shutdown.await.unwrap();
                Ok(())
            }
        });
        let (client, bootstrap, worker, ()) = tokio::join!(
            control(owner, request, shutdown, ready, reports),
            bootstrap,
            session,
            async {
                signal.await.unwrap();
                for index in 0..count {
                    if index != 0 {
                        changes.changed().await.unwrap();
                    }
                    assert_eq!(*changes.borrow_and_update(), Some(selected(index)));
                    advance.send(()).await.unwrap();
                }
                stop.send(()).unwrap();
            }
        );
        for result in [client, bootstrap, worker] {
            assert_eq!(result, Ok(()));
        }
    }
}

#[tokio::test]
async fn missing_initial_report_cancels_and_preserves_a_cleanup_failure() {
    let (owner, worker) = duplex(128);
    let (_stop, shutdown) = oneshot::channel();
    let (ready, signal) = oneshot::channel();
    let (client, session) = tokio::join!(
        control(owner, pool(), shutdown, ready, watch::channel(None).0),
        serve(worker, |_, shutdown, ready, _reports| async move {
            ready.send(()).unwrap();
            shutdown.await.unwrap();
            Err(Error::Cleanup)
        })
    );
    assert!(signal.await.is_err());
    assert_eq!(client, Err(Error::Cleanup));
    assert_eq!(session, Err(Error::Cleanup));
}

#[tokio::test]
async fn queued_outage_cannot_replace_the_first_report_at_the_bootstrap() {
    let (owner, broker) = duplex(512);
    let (proxy, mut peer) = duplex(512);
    let (stop, shutdown) = oneshot::channel();
    let (ready, signal) = oneshot::channel();
    let (reports, mut changes) = watch::channel(None);
    let outage = PoolStatus {
        active: None,
        healthy_mask: 0,
        latency_ms: None,
        switches: 0,
    };
    let (result, broker, peer, client) = tokio::join!(
        control(owner, pool(), shutdown, ready, reports),
        serve(broker, |e, s, r, h| control(proxy, e, s, r, h)),
        async move {
            let request = receive(&mut peer).await.unwrap();
            let mut health = Health::new(&request);
            for frame in [status(), outage] {
                peer.write_all(&health.encode(frame).unwrap())
                    .await
                    .unwrap();
            }
            if peer.read_u8().await.ok() != Some(STOP) {
                return false;
            }
            peer.write_u8(DONE).await.is_ok()
        },
        async {
            if signal.await.is_err() {
                return false;
            }
            let got_outage = changes.wait_for(|s| *s == Some(outage)).await.is_ok();
            stop.send(()).is_ok() && got_outage
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(broker, Ok(()));
    assert!(client && peer);
}

#[tokio::test]
async fn rejects_corrupt_health_without_false_readiness_or_cleanup() {
    let good = Health::new(&fixture()).encode(status()).unwrap();
    for (index, bad) in [
        (0, UPDATE),
        (1, 0),
        (1, 2),
        (1, 255),
        (2, 0),
        (2, 3),
        (3, 255),
        (4, 0),
        (8, 1),
    ] {
        let (owner, mut peer) = duplex(128);
        let (_stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (reports, changes) = watch::channel(None);
        let (client, ()) = tokio::join!(
            control(owner, fixture(), shutdown, ready, reports),
            async move {
                receive(&mut peer).await.unwrap();
                let mut frame = good;
                frame[index] = bad;
                peer.write_all(&frame).await.unwrap();
            }
        );
        assert_eq!(client, Err(Error::Pipe));
        assert!(signal.await.is_err());
        assert!(changes.borrow().is_none());
    }
    let mut health = Health::new(&pool());
    health.check(status()).unwrap();
    let changed = PoolStatus {
        active: Some(1),
        healthy_mask: 2,
        ..status()
    };
    assert!(health.check(changed).is_err());
    health
        .check(PoolStatus {
            switches: 1,
            ..changed
        })
        .unwrap();
    assert!(health.check(status()).is_err());
    assert!(health.read(&mut &good[1..], READY).await.is_err());
    for end in 1..good.len() {
        assert!(health.read(&mut &good[1..end], UPDATE).await.is_err());
    }
}

#[tokio::test]
async fn stop_drains_crossing_reports_and_requires_real_done() {
    for terminal in [DONE, UPDATE, READY, 255] {
        let (owner, mut peer) = duplex(128);
        let (stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (client, ()) = tokio::join!(
            control(owner, fixture(), shutdown, ready, watch::channel(None).0),
            async move {
                let request = receive(&mut peer).await.unwrap();
                let mut health = Health::new(&request);
                peer.write_all(&health.encode(status()).unwrap())
                    .await
                    .unwrap();
                signal.await.unwrap();
                stop.send(()).unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), STOP);
                let crossing = PoolStatus {
                    latency_ms: Some(u16::from(DONE)),
                    ..status()
                };
                peer.write_all(&health.encode(crossing).unwrap())
                    .await
                    .unwrap();
                peer.write_u8(terminal).await.unwrap();
            }
        );
        assert_eq!(client.is_ok(), terminal == DONE);
    }
}

#[test]
fn outage_cannot_hide_a_channel_change_without_a_switch() {
    let mut health = Health::new(&pool());
    health.check(status()).unwrap();
    let outage = PoolStatus {
        active: None,
        healthy_mask: 0,
        latency_ms: None,
        switches: 0,
    };
    health.check(outage).unwrap();
    let changed = PoolStatus {
        active: Some(1),
        healthy_mask: 2,
        ..status()
    };
    assert_eq!(health.check(changed), Err(Error::Pipe));
    health.check(status()).unwrap();
    // The controller can miss a selection and see its count during outage.
    health
        .check(PoolStatus {
            switches: 1,
            ..outage
        })
        .unwrap();
    health
        .check(PoolStatus {
            switches: 1,
            ..changed
        })
        .unwrap();
}

#[tokio::test]
async fn parent_loss_or_unrecognized_command_requests_shutdown() {
    for command in [None, Some(99), Some(STOP)] {
        let (mut owner, peer) = duplex(128);
        let worker = serve(peer, |_, shutdown, ready, reports| async move {
            reports.send_replace(Some(status()));
            ready.send(()).unwrap();
            shutdown.await.unwrap();
            Ok(())
        });
        let (result, ()) = tokio::join!(worker, async move {
            owner.write_all(&encode(&fixture()).unwrap()).await.unwrap();
            let mut reply = [0; 9];
            owner.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], READY);
            if let Some(byte) = command {
                owner.write_u8(byte).await.unwrap();
                if byte == STOP {
                    assert_eq!(owner.read_u8().await.unwrap(), DONE);
                }
            }
        });
        assert_eq!(result.is_ok(), command == Some(STOP));
    }
}
