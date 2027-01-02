use super::*;
use crate::{
    PoolMode,
    pool::{Pool, measure},
    proxy::Probes,
};
use sail_netstack::{
    SendControl, SeqNumber, TcpFlags, emit_tcp_segment, emit_udp_packet, parse_ip_packet,
    parse_tcp_segment, parse_udp_datagram,
};
use shadowsocks_service::shadowsocks::{
    ProxyListener, ProxySocket, config::ServerType, context::Context, relay::socks5::Address,
};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use tokio::{
    io::{DuplexStream, duplex},
    task::JoinSet,
};
use waymesh_engine::{Egress, Server, ServerConfig, generate_pair};
use waymesh_link::{Endpoint, Method, PROBE_ADDR, PROBE_LEN, desktop::TUN_IP};

async fn vless() -> (ChannelEndpoint, Server, ServerConfig) {
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let (client, config) = generate_pair(addr, addr).unwrap();
    (
        client.into(),
        config.start(Egress::ProbesOnly).await.unwrap(),
        config,
    )
}

// Use the original shadowsocks-rust server implementation on loopback.
// Only the internal challenge address is accepted, with no egress socket.
async fn ss(
    method: Method,
    tasks: &mut JoinSet<()>,
    observed: mpsc::Sender<(Method, u8, u8)>,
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
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            assert_eq!(
                stream.handshake().await.unwrap(),
                Address::SocketAddress(PROBE_ADDR)
            );
            let mut data = [0; PROBE_LEN];
            stream.read_exact(&mut data).await.unwrap();
            tcp_observed.try_send((method, 6, data[0])).unwrap();
            stream.write_all(&data).await.unwrap();
        }
    });
    tasks.spawn(async move {
        let mut buf = vec![0; 65536];
        loop {
            let (n, peer, target, _, control) = udp.recv_from_with_ctrl(&mut buf).await.unwrap();
            assert_eq!(n, PROBE_LEN);
            assert_eq!(target, Address::SocketAddress(PROBE_ADDR));
            observed.try_send((method, 17, buf[0])).unwrap();
            let mut reply = control.unwrap();
            reply.server_session_id = 1234567;
            udp.send_to_with_ctrl(peer, &target, &reply, &buf[..n])
                .await
                .unwrap();
        }
    });
    endpoint.into()
}

async fn packet(peer: &mut DuplexStream) -> Vec<u8> {
    let mut head = [0; 4];
    peer.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0] >> 4, 4);
    let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
    let mut bytes = vec![0; size];
    bytes[..4].copy_from_slice(&head);
    peer.read_exact(&mut bytes[4..]).await.unwrap();
    bytes
}

async fn roundtrip(peer: &mut DuplexStream, port: u16, marker: u8) {
    let source = SocketAddr::from((TUN_IP, port));
    let body = [marker; PROBE_LEN];
    let bytes = emit_udp_packet(source, PROBE_ADDR, &body, 64, 1).unwrap();
    peer.write_all(&bytes).await.unwrap();
    loop {
        let bytes = packet(peer).await;
        if let Ok(reply) = parse_udp_datagram(parse_ip_packet(&bytes, true).unwrap(), true) {
            assert_eq!((reply.source, reply.destination), (PROBE_ADDR, source));
            assert_eq!(reply.payload, body);
            break;
        }
    }
    let syn = SendControl {
        sequence: SeqNumber::new(700),
        acknowledgment: SeqNumber::new(0),
        flags: TcpFlags::SYN,
        window: 32_000,
    };
    peer.write_all(&emit_tcp_segment(source, PROBE_ADDR, syn, &[], 64, 2).unwrap())
        .await
        .unwrap();
    let ack = loop {
        let bytes = packet(peer).await;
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
    peer.write_all(&emit_tcp_segment(source, PROBE_ADDR, ack, &body, 64, 3).unwrap())
        .await
        .unwrap();
    loop {
        let bytes = packet(peer).await;
        let reply = parse_tcp_segment(parse_ip_packet(&bytes, true).unwrap(), true).unwrap();
        if reply.destination == source && !reply.payload.is_empty() {
            assert_eq!(reply.source, PROBE_ADDR);
            assert_eq!(reply.payload, body);
            return;
        }
    }
}

#[tokio::test]
async fn live_vless_loss_moves_both_packet_paths_to_a_verified_standby() {
    let (first, a, primary_config) = vless().await;
    let (second, b, _) = vless().await;
    let endpoints = [first, second];
    let channels = endpoints.clone();
    let (switch, bridge) = bridge();
    let (mut device, mut peer) = duplex(65536);
    let (stop, shutdown) = oneshot::channel();
    let control = async move {
        let mut source = 0u16;
        let probes = Probes::bind(2, switch, async || {
            source += 1;
            Ok(source)
        })
        .await
        .unwrap();
        let mut pool = Pool::new(PoolMode::Priority);
        let peer = tokio::sync::Mutex::new(&mut peer);
        let mut servers = [Some(a), Some(b)];
        for (changes, expected) in [(0, 0), (1, 1), (2, 0)] {
            let samples = measure(&endpoints).await;
            assert_eq!(samples[0].is_some(), expected == 0);
            assert_eq!(samples[1].is_some(), changes < 2);
            let status = pool
                .confirm(samples, |index, retry| {
                    probes.verify(index, retry, async |&source| {
                        let mut peer = peer.lock().await;
                        roundtrip(&mut peer, 30000 + source, changes + 1).await;
                        Ok(())
                    })
                })
                .await;
            assert_eq!(status.active, Some(expected));
            assert_eq!(status.switches, u32::from(changes));
            servers[usize::from(expected)]
                .take()
                .unwrap()
                .stop()
                .await
                .unwrap();
            if changes == 1 {
                let gone = pool
                    .confirm(measure(&endpoints).await, async |_, _| {
                        panic!("no working path")
                    })
                    .await;
                assert_eq!(gone.active, None);
                assert_eq!(gone.healthy_mask, 0);
                servers[0] = Some(primary_config.start(Egress::ProbesOnly).await.unwrap());
            }
        }
        stop.send(()).unwrap();
        std::future::pending().await
    };
    timeout(
        Duration::from_secs(30),
        bridge.drive(&channels, &mut device, shutdown, control),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn mixed_switches_reuse_the_adapter_and_interoperate_with_all_three_ss_methods() {
    let (first, server, _) = vless().await;
    let mut tasks = JoinSet::new();
    let (record, mut observed) = mpsc::channel(8);
    let mut channels = vec![first];
    for method in Method::ALL {
        channels.push(ss(method, &mut tasks, record.clone()).await);
    }
    let (switch, bridge) = bridge();
    let (mut device, mut peer) = duplex(65536);
    let (_stop, shutdown) = oneshot::channel();
    let control = async move {
        assert!(switch.select(6, false).await.is_err());
        for (marker, index) in [0, 1, 0, 2, 0, 3, 0].into_iter().enumerate() {
            switch.select(index, false).await.unwrap();
            timeout(
                Duration::from_secs(5),
                roundtrip(&mut peer, 31000, marker as u8 + 1),
            )
            .await
            .expect("UDP and TCP must return on this generation");
            switch.select(index, false).await.unwrap();
        }
        switch.select(0, true).await.unwrap();
        roundtrip(&mut peer, 31000, 255).await;
        Ok(())
    };
    timeout(
        Duration::from_secs(45),
        bridge.drive(&channels, &mut device, shutdown, control),
    )
    .await
    .unwrap()
    .unwrap();
    for (marker, method) in [2, 4, 6].into_iter().zip(Method::ALL) {
        for transport in [17, 6] {
            assert_eq!(observed.try_recv().unwrap(), (method, transport, marker));
        }
    }
    assert!(observed.try_recv().is_err());
    server.stop().await.unwrap();
    assert!(tasks.try_join_next().is_none());
    tasks.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn uncertain_retirement_fails_closed_until_the_controller_stops() {
    let (switch, bridge) = bridge();
    let guard = bridge.refuse_until_stop();
    tokio::pin!(guard);
    for index in [0, 1, 0] {
        tokio::select! {
            result = &mut guard => panic!("released guard early: {result:?}"),
            result = switch.select(index, false) => assert_eq!(result, Err(Error::Relay)),
        }
    }
    drop(switch);
    assert_eq!(guard.await, Err(Error::Cleanup));
}

#[tokio::test(start_paused = true)]
async fn cancellation_before_selection_closes_the_adapter_without_starting_a_stack() {
    let (switch, bridge) = bridge();
    let (mut device, mut peer) = duplex(32);
    let (stop, shutdown) = oneshot::channel();
    drop(stop);
    let control = async move {
        switch.select(0, false).await?;
        panic!("no selection expected");
    };
    bridge
        .drive(&[], &mut device, shutdown, control)
        .await
        .unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
