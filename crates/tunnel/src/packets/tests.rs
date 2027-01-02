use super::*;
use crate::{PoolMode, PoolStatus, pool::Pool, proxy::Probes};
use std::collections::HashSet;
use tokio::{
    io::{DuplexStream, duplex},
    task::JoinSet,
};
use waymesh_engine::Egress;
use waymesh_link::{Method, PROBE_ADDR};

#[path = "../../tests/support/mod.rs"]
mod support;
use support::{Echo, relay, roundtrip, ss};

async fn confirm(
    pool: &mut Pool,
    probes: &Probes<u16, Switch>,
    peer: &mut DuplexStream,
    samples: Samples,
    round: u8,
) -> PoolStatus {
    let peer = tokio::sync::Mutex::new(peer);
    pool.confirm(samples, |index, retry| {
        probes.verify(index, retry, async |&source| {
            let mut peer = peer.lock().await;
            roundtrip(&mut **peer, 30000 + source + 100 * u16::from(round), round).await;
            Ok(())
        })
    })
    .await
}

async fn bind(switch: Switch) -> Probes<u16, Switch> {
    let mut source = 0u16;
    Probes::bind(2, switch, async || {
        source += 1;
        Ok(source)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn live_vless_loss_moves_both_packet_paths_to_a_verified_standby() {
    loss_and_recovery(Protocol::Vless, Protocol::Vless).await;
}

#[tokio::test]
async fn active_wireguard_probes_keep_the_tun_live_then_fail_over_and_recover() {
    loss_and_recovery(Protocol::Wireguard, Protocol::Trojan).await;
}

async fn loss_and_recovery(primary: Protocol, backup: Protocol) {
    let (first, a, primary_config, _first_port) = relay(primary).await;
    let (second, b, _, _second_port) = relay(backup).await;
    let endpoints = [first, second];
    let (switch, bridge) = bridge();
    let (mut device, mut peer) = duplex(65536);
    let (stop, shutdown) = oneshot::channel();
    let control = async move {
        let probes = bind(switch).await;
        let mut pool = Pool::new(PoolMode::Priority);
        let mut servers = [Some(a), Some(b)];
        // Two healthy rounds on the same live peer. A separate WireGuard
        // client for the second probe would take over the TUN's return path.
        for (round, changes, expected) in [(1, 0, 0), (2, 0, 0), (3, 1, 1), (4, 2, 0)] {
            let samples = probes.selector().measure().await;
            assert_eq!(samples[0].is_some(), expected == 0);
            assert_eq!(samples[1].is_some(), changes < 2);
            let status = confirm(&mut pool, &probes, &mut peer, samples, round).await;
            assert_eq!(status.active, Some(expected));
            assert_eq!(status.switches, changes);
            assert_eq!(status.healthy_mask, [3, 2, 1][changes as usize]);
            if round == 1 {
                continue;
            }
            servers[usize::from(expected)]
                .take()
                .unwrap()
                .stop()
                .await
                .unwrap();
            if changes == 1 {
                assert_outage(&mut pool, &probes, changes).await;
                servers[0] = Some(primary_config.start(Egress::ProbesOnly).await.unwrap());
            }
        }
        stop.send(()).unwrap();
        std::future::pending().await
    };
    timeout(
        Duration::from_secs(30),
        bridge.drive(&endpoints, &mut device, shutdown, control),
    )
    .await
    .unwrap()
    .unwrap();
}

async fn assert_outage(pool: &mut Pool, probes: &Probes<u16, Switch>, switches: u32) {
    let outage = pool
        .confirm(probes.selector().measure().await, async |_, _| {
            panic!("no candidate may be selected during a total outage")
        })
        .await;
    assert_eq!(
        outage,
        PoolStatus {
            active: None,
            healthy_mask: 0,
            latency_ms: None,
            switches,
        }
    );
}

fn assert_ss_echo(observed: &mut mpsc::Receiver<Echo>, method: Method, marker: u8) {
    assert!(matches!(observed.try_recv(), Ok(Echo::Udp(m, n, _)) if (m, n) == (method, marker)));
    assert!(observed.try_recv() == Ok(Echo::Tcp(method, marker)));
}

#[tokio::test]
async fn mixed_priority_fails_over_returns_after_three_checks_and_recovers_from_outage() {
    let (primary, server, config, _guard) = relay(Protocol::Anytls).await;
    let mut tasks = JoinSet::new();
    let (record, mut observed) = mpsc::channel(8);
    let method = Method::Aes256Gcm;
    let (target, allowed) = tokio::sync::watch::channel(PROBE_ADDR);
    let backup = support::ss_echo(method, &mut tasks, record, allowed).await;
    let endpoints = [primary, backup];
    let (switch, bridge) = bridge();
    let (mut device, mut peer) = duplex(65536);
    let (_stop, shutdown) = oneshot::channel();
    let control = async move {
        let probes = bind(switch).await;
        let mut pool = Pool::new(PoolMode::Priority);
        let mut primary = Some(server);
        // The first two wins by the recovered primary leave new flows on SS.
        // Only the third win may switch the still-healthy attachment back.
        for (round, active, healthy_mask, switches) in [
            (1, 0, 0b11, 0),
            (2, 1, 0b10, 1),
            (3, 1, 0b11, 1),
            (4, 1, 0b11, 1),
            (5, 0, 0b11, 2),
            (6, 1, 0b10, 3),
            (7, 0, 0b01, 4),
        ] {
            let samples = probes.selector().measure().await;
            // Both direct challenges finish before measure returns. Drain
            // them here so a random probe byte cannot pass for a TUN echo.
            if samples[1].is_some() {
                observed.try_recv().unwrap();
                observed.try_recv().unwrap();
            }
            assert!(observed.try_recv().is_err());
            let status = confirm(&mut pool, &probes, &mut peer, samples, round).await;
            assert_eq!(status.active, Some(active), "round {round}");
            assert_eq!(status.healthy_mask, healthy_mask);
            assert_eq!(status.latency_ms, samples[usize::from(active)]);
            assert_eq!(status.switches, switches);
            // Start an independent flow after confirmation, without issuing
            // another selection or using a verification source.
            roundtrip(&mut peer, 31000 + u16::from(round), round + 10).await;
            if active == 1 {
                assert_ss_echo(&mut observed, method, round);
                assert_ss_echo(&mut observed, method, round + 10);
            }
            assert!(observed.try_recv().is_err());
            if active == 0 {
                primary.take().unwrap().stop().await.unwrap();
            }
            if round == 6 {
                // Refuse the last relay's challenges. A direct fallback would
                // contact these sockets instead of the encrypted echo server.
                let (trap, tcp, udp) = support::loopback_pair();
                let tcp = tcp.listen(1).unwrap().into_std().unwrap();
                udp.set_nonblocking(true).unwrap();
                target.send(trap).unwrap();
                assert_outage(&mut pool, &probes, switches).await;
                support::roundtrip_to(&mut peer, 32000, 99, trap).await;
                assert_ss_echo(&mut observed, method, 99);
                assert!(tasks.try_join_next().is_none());
                tasks.shutdown().await;
                assert_outage(&mut pool, &probes, switches).await;
                assert!(
                    tcp.accept()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                );
                assert!(
                    udp.recv_from(&mut [0])
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                );
            }
            if matches!(round, 2 | 6) {
                primary = Some(config.start(Egress::ProbesOnly).await.unwrap());
            }
        }
        Ok(())
    };
    timeout(
        Duration::from_secs(30),
        bridge.drive(&endpoints, &mut device, shutdown, control),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn mixed_switches_reuse_the_adapter_and_interoperate_with_all_three_ss_methods() {
    let mut sessions = HashSet::new();
    for protocol in Protocol::ALL {
        mixed_switches(protocol, &mut sessions).await;
    }
}

async fn mixed_switches(protocol: Protocol, sessions: &mut HashSet<u64>) {
    let (first, server, _, _port) = relay(protocol).await;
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
            .unwrap_or_else(|_| panic!("missing UDP or TCP for {protocol} at switch {marker}"));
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
        let Echo::Udp(seen, data, session) = observed.try_recv().unwrap() else {
            panic!("expected UDP before TCP");
        };
        assert_eq!((seen, data), (method, marker));
        assert_ne!(session, 0);
        assert!(sessions.insert(session), "reused SS server session");
        assert_eq!(observed.try_recv().unwrap(), Echo::Tcp(method, marker));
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
            result = switch.measure() => assert_eq!(result, Samples::default()),
        }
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
