use super::*;
use crate::{MAX_ENDPOINTS, PoolMode, pool::Pool};
use std::net::Ipv4Addr;
use tokio::time::sleep;
use waymesh_link::Method;

#[tokio::test]
async fn supervisor_with_the_pinned_proxy_can_run_on_a_tokio_worker() {
    fn assert_send(_: impl Send) {}
    async fn echo(_: &usize) -> io::Result<()> {
        unreachable!()
    }
    // Compile the actual callback on Linux too, without polling the worker.
    let endpoints = endpoints::<1>();
    let probes = reserved(&endpoints).await;
    let mut pool = Pool::new(PoolMode::Priority);
    let channels = endpoints.clone().map(Into::into);
    let control = pool.supervise(
        || crate::pool::measure(&channels),
        [None; MAX_ENDPOINTS],
        tokio::sync::oneshot::channel().0,
        tokio::sync::watch::channel(None).0,
        || Ok(()),
        |index, retry| probes.verify(index, retry, echo),
    );
    assert_send(control);
}

fn endpoints<const N: usize>() -> [Endpoint; N] {
    std::array::from_fn(|i| {
        Endpoint::generate(Ipv4Addr::new(203, 0, 113, 9), 4000 + i as u16).unwrap()
    })
}

async fn reserved(endpoints: &[Endpoint]) -> Probes<usize> {
    let proxy = Proxy::new(endpoints, 0).await.unwrap();
    let mut next = 0;
    let probes = proxy
        .bind_probes(async || {
            let source = next;
            next += 1;
            Ok(source)
        })
        .await
        .unwrap();
    assert_eq!(next, SOURCES_PER_CHANNEL * endpoints.len());
    probes
}

#[tokio::test]
async fn partial_probe_reservation_releases_all_earlier_sockets() {
    let endpoints = endpoints::<2>();
    let proxy = Proxy::new(&endpoints, 0).await.unwrap();
    let source = Arc::new(());
    let failed = proxy
        .bind_probes(async || {
            // Fail midway through the second bank.
            if Arc::strong_count(&source) > SOURCES_PER_CHANNEL + SOURCES_PER_CHANNEL / 2 {
                return Err(io::Error::from(io::ErrorKind::AddrNotAvailable));
            }
            Ok(source.clone())
        })
        .await;
    assert!(matches!(failed, Err(Error::Interface)));
    assert_eq!(Arc::strong_count(&source), 1);
}

#[tokio::test]
async fn both_tun_handles_switch_together_and_existing_references_survive() {
    let ip = Ipv4Addr::new(203, 0, 113, 9);
    let endpoints = [
        Endpoint::generate(ip, 4000).unwrap(),
        Endpoint::generate_with_method(ip, 4001, Method::Aes128Gcm).unwrap(),
        Endpoint::generate(Ipv4Addr::new(203, 0, 113, 10), 4000).unwrap(),
    ];
    let proxy = Proxy::new(&endpoints, 0).await.unwrap();
    let tcp = proxy.handle();
    let udp = tcp.clone();
    let previous = tcp.best_tcp_server();
    let mut next = 0;
    let probes = proxy
        .bind_probes(async || {
            next += 1;
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 50000 + next)))
        })
        .await
        .unwrap();
    let mut associations = std::collections::HashMap::new();
    for index in [0, 1, 0, 2, 1, 1, 0] {
        let mut selected = None;
        let success = probes
            .verify(index, false, async |socket| {
                assert!(selected.replace(*socket).is_none());
                Ok(())
            })
            .await;
        assert!(success);
        let source = selected.unwrap();
        // Model the dependency's source-only cache. The first server
        // remains pinned to this tuple when another channel is selected.
        let cached = associations
            .entry(source)
            .or_insert_with(|| udp.best_udp_server());
        let expected = endpoints[index].server_config().unwrap();
        assert!(!tcp.is_empty());
        assert_eq!(udp.servers().count(), 1);
        for handle in [tcp.best_tcp_server(), udp.best_udp_server(), cached.clone()] {
            assert!(handle.connect_opts_ref().tcp.nodelay);
            let actual = handle.server_config();
            assert!(actual.addr() == expected.addr());
            assert!(actual.key() == expected.key());
            assert_eq!(actual.method(), expected.method());
            assert_eq!(actual.source(), ServerSource::Default);
            assert!(actual.mode().enable_tcp() && actual.mode().enable_udp());
        }
        assert!(previous.server_config().key() == endpoints[0].server_config().unwrap().key());
    }
    assert_eq!(associations.len(), endpoints.len());
}

#[tokio::test(start_paused = true)]
async fn both_attempts_share_the_deadline_and_retry_uses_the_remaining_time() {
    let endpoints = endpoints::<1>();
    let probes = reserved(&endpoints).await;
    let mut attempts = vec![];
    let start = Instant::now();
    let ok = probes
        .verify(0, false, async |&source| {
            attempts.push((source, start.elapsed().as_secs()));
            std::future::pending().await
        })
        .await;
    assert!(!ok);
    assert_eq!(attempts, [(0, 0), (1, 4)]);
    assert_eq!(start.elapsed(), Duration::from_secs(8));

    let start = Instant::now();
    let ok = probes
        .verify(0, true, async |&source| {
            assert_eq!(source, 2);
            sleep(Duration::from_secs(7)).await;
            Ok(())
        })
        .await;
    assert!(ok);
    assert_eq!(start.elapsed(), Duration::from_secs(7));

    let start = Instant::now();
    let ok = probes
        .verify(0, false, async |&source| {
            if source == 2 {
                sleep(Duration::from_secs(1)).await;
                return Err(io::ErrorKind::InvalidData.into());
            }
            assert_eq!(source, 3);
            sleep(Duration::from_secs(6)).await;
            Ok(())
        })
        .await;
    assert!(ok);
    assert_eq!(start.elapsed(), Duration::from_secs(7));
}

#[tokio::test(start_paused = true)]
async fn echoes_ready_exactly_at_the_deadline_cannot_confirm_a_channel() {
    let endpoints = endpoints::<2>();
    let probes = reserved(&endpoints).await;
    let start = Instant::now();
    let mut replies = 0;
    let ok = probes
        .verify(0, false, async |_| {
            sleep(VERIFY / 2).await;
            replies += 1;
            Ok(())
        })
        .await;
    assert!(!ok);
    assert_eq!(replies, 2);
    assert_eq!(start.elapsed(), VERIFY);
}

#[tokio::test(start_paused = true)]
async fn delayed_dispatch_cannot_mix_channels_after_a_full_turn_of_the_bank() {
    let endpoints = endpoints::<2>();
    let probes = reserved(&endpoints).await;
    let start = Instant::now();
    let mut seen = Vec::new();
    // A packet queued just before timeout can be dispatched via the new
    // balancer. Its source may stay pinned to channel 2 for five minutes.
    for round in 0..SOURCES_PER_CHANNEL - 1 {
        let ok = probes
            .verify(0, round != 0, async |&source| {
                seen.push(source);
                std::future::pending().await
            })
            .await;
        assert!(!ok);
        assert!(probes.verify(1, false, async |_| Ok(())).await);
        sleep(Duration::from_secs(10)).await;
    }
    assert_eq!(seen, (0..SOURCES_PER_CHANNEL).collect::<Vec<_>>());
    let first_expiry = start + VERIFY / 2 + QUARANTINE;
    tokio::time::sleep_until(first_expiry - Duration::from_millis(1)).await;
    let mut direct = [None; MAX_ENDPOINTS];
    direct[0] = Some(2);
    let mut pool = Pool::new(PoolMode::Priority);
    let failed = pool
        .confirm(direct, |index, retry| {
            probes.verify(index, retry, async |_| panic!("still quarantined"))
        })
        .await;
    assert_eq!(failed.active, None);
    assert_eq!(failed.healthy_mask, 0);
    let udp = probes.proxy.handle().best_udp_server();
    assert!(udp.server_config().key() == endpoints[1].server_config().unwrap().key());
    tokio::time::sleep_until(first_expiry).await;
    let restored = pool
        .confirm(direct, |index, retry| {
            probes.verify(index, retry, async |&source| {
                assert_eq!(source, 0);
                Ok(())
            })
        })
        .await;
    assert_eq!(restored.active, Some(0));
}

#[tokio::test(start_paused = true)]
async fn sustained_tun_timeouts_keep_a_fresh_source_available_under_backoff() {
    let endpoints = endpoints::<2>();
    let probes = reserved(&endpoints).await;
    let mut direct = [None; MAX_ENDPOINTS];
    direct[..2].fill(Some(1));
    let mut pool = Pool::new(PoolMode::Priority);
    let last = std::cell::RefCell::new([None; 2 * SOURCES_PER_CHANNEL]);
    for round in 0..2 * SOURCES_PER_CHANNEL {
        let start = Instant::now();
        let status = pool
            .confirm(direct, |index, retry| {
                probes.verify(index, retry, async |&source| {
                    let now = Instant::now();
                    let previous = last.borrow_mut()[source].replace(now);
                    assert!(previous.is_none_or(|t| now - t >= QUARANTINE));
                    std::future::pending().await
                })
            })
            .await;
        assert_eq!(status.active, None);
        assert_eq!(start.elapsed(), VERIFY * 2);
        sleep(pool.delay()).await;
        if round == 0 {
            assert_eq!(last.borrow().iter().flatten().count(), 4);
        }
    }
    let restored = pool
        .confirm(direct, |index, retry| {
            probes.verify(index, retry, async |_| Ok(()))
        })
        .await;
    assert_eq!(restored.active, Some(0));
    assert_eq!(pool.delay(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn failed_tun_attempts_back_off_and_direct_failure_cannot_consume_the_reserve() {
    let endpoints = endpoints::<1>();
    let probes = reserved(&endpoints).await;
    let mut pool = Pool::new(PoolMode::Priority);
    let mut direct = [None; MAX_ENDPOINTS];
    direct[0] = Some(2);
    let failed = pool
        .confirm(direct, |index, retry| {
            probes.verify(index, retry, async |_| {
                Err(io::ErrorKind::InvalidData.into())
            })
        })
        .await;
    assert_eq!(failed.active, None);
    assert_eq!(failed.healthy_mask, 0);
    assert_eq!(pool.delay(), Duration::from_secs(2));
    for delay in [4, 8, 16, 30, 30] {
        let offline = pool
            .confirm([None; MAX_ENDPOINTS], async |_, _| {
                panic!("unexpected TUN probe")
            })
            .await;
        assert_eq!(offline, failed);
        assert_eq!(pool.delay(), Duration::from_secs(delay));
    }
    let restored = pool
        .confirm(direct, |index, retry| {
            probes.verify(index, retry, async |&source| {
                assert_eq!(source, 2);
                Ok(())
            })
        })
        .await;
    assert_eq!(restored.active, Some(0));
    assert_eq!(restored.healthy_mask, 1);
    assert_eq!(pool.delay(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn repeated_exit_restarts_retire_pinned_sources_then_reuse_the_oldest() {
    let endpoints = endpoints::<1>();
    let probes = reserved(&endpoints).await;
    let mut expires = [Instant::now(); SOURCES_PER_CHANNEL];
    for round in 0..=2 * SOURCES_PER_CHANNEL {
        let mut attempts = Vec::new();
        let ok = probes
            .verify(0, false, async |&source| {
                attempts.push(source);
                if expires[source] > Instant::now() {
                    return std::future::pending().await;
                }
                expires[source] = Instant::now() + Duration::from_secs(120);
                Ok(())
            })
            .await;
        assert!(ok);
        let expected = round % SOURCES_PER_CHANNEL;
        if round == 0 {
            assert_eq!(attempts, [0]);
        } else {
            assert_eq!(attempts, [(round - 1) % SOURCES_PER_CHANNEL, expected]);
        }
        sleep(Duration::from_secs(10)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn direct_loss_skips_a_stale_tuple_even_after_standby_and_priority_hold() {
    let endpoints = endpoints::<2>();
    let probes = reserved(&endpoints).await;
    let mut pool = Pool::new(PoolMode::Priority);
    let mut seen = Vec::new();
    for (ms, expected, switches) in [
        ([1, 1], 0, 0),
        ([0, 1], 1, 1),
        ([1, 1], 1, 1),
        ([1, 1], 1, 1),
        ([1, 1], 0, 2),
        ([1, 1], 0, 2),
    ] {
        let mut samples = [None; MAX_ENDPOINTS];
        for (i, time) in ms.into_iter().enumerate() {
            samples[i] = (time != 0).then_some(time);
        }
        let (source, mut attempts) = (std::cell::Cell::new(None), 0);
        let status = pool
            .confirm(samples, |index, retry| {
                attempts += 1;
                probes.verify(index, retry, async |&socket| {
                    assert!(source.replace(Some(socket)).is_none());
                    Ok(())
                })
            })
            .await;
        assert_eq!(attempts, 1);
        assert_eq!(status.active, Some(expected));
        assert_eq!(status.switches, switches);
        seen.push(source.get().unwrap());
    }
    let standby = SOURCES_PER_CHANNEL;
    assert_eq!(seen, [0, standby, standby, standby, 1, 1]);
}
