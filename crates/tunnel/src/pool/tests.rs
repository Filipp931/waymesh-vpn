use super::*;
use std::cell::Cell;

#[tokio::test]
async fn control_precedes_busy_data_and_shutdown_precedes_both() {
    use std::{future::poll_fn, task::Poll};

    let (_stop, shutdown) = oneshot::channel();
    let checks = Cell::new(0);
    let packets = Cell::new(0);
    let control = poll_fn(|_| {
        checks.set(checks.get() + 1);
        Poll::Pending
    });
    let busy = poll_fn(|cx| {
        assert!(checks.get() > packets.get());
        packets.set(packets.get() + 1);
        if packets.get() == 5 {
            Poll::Ready(Ok(()))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    });
    assert_eq!(drive(shutdown, control, busy).await, Err(Error::Stopped));
    assert_eq!(packets.get(), 5);

    let (stop, shutdown) = oneshot::channel();
    stop.send(()).unwrap();
    assert_eq!(
        drive(
            shutdown,
            async { panic!("unexpected verification") },
            async { panic!("unexpected packet") },
        )
        .await,
        Ok(())
    );
}

fn samples(ms: [u16; 3]) -> Samples {
    let mut result = [None; MAX_ENDPOINTS];
    for (sample, value) in result.iter_mut().zip(ms) {
        *sample = (value != 0).then_some(value);
    }
    result
}

async fn observe(pool: &mut Pool, ms: [u16; 3]) -> PoolStatus {
    pool.confirm(samples(ms), async |_, _| true).await
}

#[tokio::test]
async fn quality_requires_both_margins_and_a_continuous_streak() {
    let mut pool = Pool::new(PoolMode::Quality);
    let first = observe(&mut pool, [200, 80, 80]).await;
    assert_eq!(
        first,
        PoolStatus {
            active: Some(1),
            healthy_mask: 0b111,
            latency_ms: Some(80),
            switches: 0,
        }
    );
    for ms in [
        [61, 80, 0],
        [170, 200, 0],
        [60, 80, 0],
        [60, 80, 0],
        [0, 80, 20],
        [60, 80, 0],
        [60, 80, 0],
    ] {
        assert_eq!(observe(&mut pool, ms).await.active, Some(1));
    }
    let better = observe(&mut pool, [60, 80, 0]).await;
    assert_eq!(better.active, Some(0));
    assert_eq!(better.switches, 1);
    let outage = observe(&mut pool, [0, 2000, 0]).await;
    assert_eq!(outage.active, Some(1));
    assert_eq!(outage.switches, 2);
}

#[tokio::test]
async fn priority_returns_only_after_three_successes_and_retries_current_on_failed_change() {
    let mut pool = Pool::new(PoolMode::Priority);
    assert_eq!(observe(&mut pool, [0, 0, 10]).await.active, Some(2));
    let all = [100, 50, 10];
    for _ in 0..2 {
        assert_eq!(observe(&mut pool, all).await.active, Some(2));
    }
    let mut tried = Vec::new();
    let status = pool
        .confirm(samples(all), |i, _| {
            tried.push(i);
            std::future::ready(i != 0)
        })
        .await;
    assert_eq!(tried, [0, 2]);
    assert_eq!(status.active, Some(2));
    assert_eq!(status.healthy_mask, 0b110);
    assert_eq!(status.switches, 0);
    for expected in [2, 2, 0] {
        assert_eq!(observe(&mut pool, all).await.active, Some(expected));
    }
    assert_eq!(observe(&mut pool, [0, 5000, 1]).await.active, Some(1));
}

#[tokio::test(start_paused = true)]
async fn rotation_uses_elapsed_time_skips_failures_and_wraps() {
    let mut pool = Pool::new(PoolMode::RoundRobin);
    let mut previous = 0;
    for (t, ms, index) in [
        (0, [90, 0, 10], 0),
        (59, [90, 10, 10], 0),
        (60, [90, 0, 10], 2),
        (120, [0, 0, 10], 2),
        (121, [90, 10, 10], 0),
        (122, [0, 10, 10], 1),
        (181, [90, 10, 10], 1),
        (182, [90, 10, 10], 2),
    ] {
        tokio::time::advance(Duration::from_secs(t - previous)).await;
        previous = t;
        let status = observe(&mut pool, ms).await;
        assert_eq!(status.active, Some(index));
    }
}

#[tokio::test(start_paused = true)]
async fn failed_checks_do_not_shorten_a_new_channels_rotation() {
    let mut pool = Pool::new(PoolMode::RoundRobin);
    let all = [Some(1); MAX_ENDPOINTS];
    let first = pool
        .confirm(all, async |i, _| {
            tokio::time::advance(Duration::from_secs(8)).await;
            i == MAX_ENDPOINTS - 1
        })
        .await;
    assert_eq!(first.active, Some(5));
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(pool.confirm(all, async |_, _| true).await.active, Some(5));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(pool.confirm(all, async |_, _| true).await.active, Some(0));
}

#[tokio::test]
async fn complete_loss_backs_off_until_a_verified_path_recovers() {
    let mut pool = Pool::new(PoolMode::Priority);
    let mut batch = [Some(1); MAX_ENDPOINTS];
    let last = MAX_ENDPOINTS - 1;
    let status = pool.confirm(batch, async |i, _| i == last).await;
    assert_eq!(status.active, Some(last as u8));
    assert_eq!(status.healthy_mask, 1 << last);
    for secs in [2, 4, 8, 16, 30, 30] {
        let status = pool.confirm(batch, async |_, _| false).await;
        assert_eq!(
            status,
            PoolStatus {
                active: None,
                healthy_mask: 0,
                latency_ms: None,
                switches: 0
            }
        );
        batch = [None; MAX_ENDPOINTS];
        assert_eq!(pool.delay().as_secs(), secs);
    }
    batch[last] = Some(25);
    let recovered = pool.confirm(batch, async |_, _| true).await;
    assert_eq!(recovered.switches, 0);
    assert_eq!(pool.delay().as_secs(), 10);
    observe(&mut pool, [0, 0, 0]).await;
    assert_eq!(observe(&mut pool, [10, 0, 0]).await.switches, 1);
}

#[tokio::test(start_paused = true)]
async fn readiness_requires_tun_echo_and_a_verified_route_table() {
    for expected in [Error::Relay, Error::Filtering] {
        let (ready, signal) = oneshot::channel();
        let (updates, receiver) = watch::channel(None);
        let result = Pool::new(PoolMode::Priority)
            .supervise(
                async || panic!("unexpected retry"),
                samples([1, 2, 0]),
                ready,
                updates,
                || Err(Error::Filtering),
                async |_, _| expected == Error::Filtering,
            )
            .await;
        assert_eq!(result, Err(expected));
        assert!(signal.await.is_err());
        assert_eq!(*receiver.borrow(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_readiness_then_recovery_maintains_leases_during_backoff() {
    let (ready, signal) = oneshot::channel();
    let (updates, mut receiver) = watch::channel(None);
    let mut pool = Pool::new(PoolMode::Priority);
    let renewals = Cell::new(0);
    let rounds = Cell::new(0);
    let monitor = pool.supervise(
        || async {
            rounds.set(rounds.get() + 1);
            if rounds.get() <= 6 {
                // Empty input cannot open any socket.
                measure(&[]).await
            } else {
                samples([0, 0, 120])
            }
        },
        samples([90, 60, 30]),
        ready,
        updates,
        || {
            renewals.set(renewals.get() + 1);
            Ok(())
        },
        async |i, _| i != 0,
    );
    let check = async {
        signal.await.unwrap();
        assert_eq!(receiver.borrow_and_update().unwrap().active, Some(1));
        for _ in 0..6 {
            receiver.changed().await.unwrap();
            assert_eq!(receiver.borrow_and_update().unwrap().active, None);
        }
        receiver.changed().await.unwrap();
        let status = receiver.borrow_and_update().unwrap();
        assert_eq!(status.active, Some(2));
        assert_eq!(status.switches, 1);
        assert!(renewals.get() >= 7);
    };
    tokio::select! {
        result = monitor => panic!("unexpected end: {result:?}"),
        () = check => (),
    }
}

#[tokio::test(start_paused = true)]
async fn maintenance_failure_cancels_even_a_pending_echo() {
    let (ready, signal) = oneshot::channel();
    let (updates, _) = watch::channel(None);
    let result = Pool::new(PoolMode::Quality)
        .supervise(
            async || panic!("unexpected retry"),
            samples([50, 0, 0]),
            ready,
            updates,
            || Err(Error::Routing),
            async |_, _| std::future::pending().await,
        )
        .await;
    assert_eq!(result, Err(Error::Routing));
    assert!(signal.await.is_err());
}
