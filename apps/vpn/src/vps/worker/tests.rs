use super::*;
use serde_json::json;

fn healthy() -> PoolStatus {
    PoolStatus {
        active: Some(0),
        healthy_mask: 1,
        latency_ms: Some(20),
        switches: 0,
    }
}

#[tokio::test]
async fn readiness_and_disconnect_follow_worker_signals() {
    let worker = Worker::default();
    let id = Uuid::new_v4();
    let (started, waiting) = oneshot::channel();
    let (proceed, prompt) = oneshot::channel();
    let other = worker.clone();
    let join = tokio::spawn(async move {
        other
            .start(
                vec![id],
                Mode::Priority,
                |shutdown, ready, reports| async move {
                    started.send(()).unwrap();
                    prompt.await.unwrap();
                    reports.send_replace(Some(healthy()));
                    ready.send(()).unwrap();
                    shutdown.await.unwrap();
                    Ok(())
                },
            )
            .await
    });
    waiting.await.unwrap();
    assert_eq!(worker.0.lock().await.connection, Phase::Connecting);
    proceed.send(()).unwrap();
    assert!(join.await.unwrap().is_ok());
    {
        let mut current = worker.0.lock().await;
        assert_eq!(current.connection, Phase::Connected);
        assert!(current.pool.is_none());
        current.observe(None, Some(99));
        assert_eq!(current.connection, Phase::Outage);
    }
    assert!(worker.disconnect(Uuid::new_v4()).await.is_err());
    assert!(worker.disconnect(id).await.is_ok());
    assert_eq!(worker.0.lock().await.connection, Phase::Disconnected);
    assert!(
        worker
            .start(vec![id], Mode::Priority, |_, _, _| async {
                Err(WorkerError::Consent)
            })
            .await
            .is_err()
    );
    assert_eq!(worker.0.lock().await.connection, Phase::Failed);
    assert!(worker.idle().await.is_ok());
}

#[tokio::test]
async fn cancellation_before_ready_retains_lease_until_cleanup_and_ignores_late_signal() {
    let worker = Worker::default();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let (started, waiting) = oneshot::channel();
    let (stopping, stopped) = oneshot::channel();
    let (cleaned, cleanup) = oneshot::channel();
    let launch = worker.start(
        vec![first, second],
        Mode::Quality,
        |shutdown, ready, reports| async move {
            started.send(()).unwrap();
            shutdown.await.unwrap();
            reports.send_replace(Some(healthy()));
            let _ = ready.send(());
            stopping.send(()).unwrap();
            cleanup.await.unwrap();
            Ok(())
        },
    );
    let cancel = async {
        waiting.await.unwrap();
        assert_eq!(worker.0.lock().await.connection, Phase::Connecting);
        worker.disconnect(first).await
    };
    let inspect = async {
        stopped.await.unwrap();
        assert_eq!(worker.0.lock().await.connection, Phase::Disconnecting);
        assert!(worker.idle().await.is_err());
        assert!(
            worker
                .start(vec![second], Mode::Priority, |_, _, _| async {
                    panic!("second worker")
                })
                .await
                .is_err()
        );
        cleaned.send(()).unwrap();
    };
    let (launch, cancel, ()) = tokio::join!(launch, cancel, inspect);
    assert!(launch.is_err());
    assert!(cancel.is_ok());
    assert!(worker.idle().await.is_ok());
    assert!(worker.0.lock().await.pool.is_none());
}

#[tokio::test]
async fn readiness_without_health_is_rejected_and_cleanup_failure_is_reported() {
    let worker = Worker::default();
    let ids = vec![Uuid::new_v4(), Uuid::new_v4()];
    let result = worker
        .start(
            ids,
            Mode::Priority,
            |shutdown, ready, _reports| async move {
                ready.send(()).unwrap();
                shutdown.await.unwrap();
                Err(WorkerError::Cleanup)
            },
        )
        .await;
    assert!(result.is_err());
    let current = worker.0.lock().await;
    assert_eq!(current.connection, Phase::Failed);
    assert_eq!(current.error, Some(WorkerError::Cleanup.to_string()));
    assert!(current.active_id.is_none());
}

#[tokio::test]
async fn outage_retains_disconnect_handle_until_stop() {
    let worker = Worker::default();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    assert!(
        worker
            .start(
                vec![first, second],
                Mode::Priority,
                |shutdown, ready, reports| async move {
                    reports.send_replace(Some(healthy()));
                    ready.send(()).unwrap();
                    shutdown.await.unwrap();
                    Ok(())
                }
            )
            .await
            .is_ok()
    );
    {
        let mut state = worker.0.lock().await;
        state.observe(
            Some(PoolStatus {
                active: None,
                latency_ms: None,
                healthy_mask: 0,
                switches: 0,
            }),
            Some(123),
        );
        assert_eq!(state.connection, Phase::Outage);
        let snapshot = json!(&*state);
        assert_eq!(snapshot["active_id"], json!(first));
        assert!(snapshot["pool"]["active_id"].is_null());
        assert_eq!(snapshot["pool"]["history"][0]["reason"], "outage");
    }
    assert!(worker.idle().await.is_err());
    assert!(worker.disconnect(second).await.is_err());
    assert!(worker.disconnect(first).await.is_ok());
    assert_eq!(worker.0.lock().await.connection, Phase::Disconnected);
}

#[tokio::test(start_paused = true)]
async fn silent_worker_stays_disconnectable_and_fresh_reports_restore_health() {
    let worker = Worker::default();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let (publish, sender) = oneshot::channel();
    assert!(
        worker
            .start(
                vec![first, second],
                Mode::Priority,
                |shutdown, ready, reports| async move {
                    reports.send_replace(Some(healthy()));
                    ready.send(()).unwrap();
                    publish.send(reports).unwrap();
                    shutdown.await.unwrap();
                    Ok(())
                }
            )
            .await
            .is_ok()
    );
    let reports = sender.await.unwrap();
    tokio::time::advance(STALE + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    {
        let current = worker.0.lock().await;
        assert_eq!(current.connection, Phase::Outage);
        assert_eq!(current.active_id, Some(first));
        let pool = current.pool.as_ref().unwrap();
        assert!(pool.active_id.is_none() && pool.latency_ms.is_none());
        assert!(pool.channels.iter().all(|c| c.healthy.is_none()));
        assert_eq!(pool.history[0].reason, "stale");
    }
    reports.send_replace(Some(PoolStatus {
        active: Some(1),
        healthy_mask: 2,
        switches: 1,
        ..healthy()
    }));
    tokio::task::yield_now().await;
    {
        let current = worker.0.lock().await;
        assert_eq!(current.connection, Phase::Connected);
        assert_eq!(current.pool.as_ref().unwrap().active_id, Some(second));
    }
    drop(reports);
    tokio::task::yield_now().await;
    assert_eq!(worker.0.lock().await.connection, Phase::Outage);
    assert!(worker.disconnect(first).await.is_ok());
}

#[test]
fn report_history_tracks_observed_switches_degradation_recovery_and_staleness() {
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    for (mode, reason) in [
        (Mode::Quality, "quality"),
        (Mode::Priority, "priority"),
        (Mode::RoundRobin, "round_robin"),
    ] {
        let mut pool = Pool::new(vec![first, second], mode);
        let both = PoolStatus {
            healthy_mask: 3,
            ..healthy()
        };
        pool.observe(Some(both), Some(10));
        assert_eq!(pool.history[0].reason, "selected");
        pool.observe(Some(both), Some(11));
        assert_eq!(pool.history.len(), 1);
        assert_eq!(pool.checked_at, Some(11));
        pool.observe(Some(healthy()), Some(12));
        assert_eq!(pool.history[0].reason, "degraded");
        pool.observe(Some(both), Some(13));
        assert_eq!(pool.history[0].reason, "restored");
        let backup = PoolStatus {
            active: Some(1),
            healthy_mask: 2,
            switches: 1,
            ..both
        };
        pool.observe(Some(backup), Some(14));
        assert_eq!(
            json!(&pool.history[0]),
            json!({"reason":"failover", "from_id":first, "to_id":second, "at":14})
        );
        let primary = PoolStatus {
            switches: 2,
            ..both
        };
        pool.observe(Some(primary), Some(15));
        assert_eq!(pool.history[0].reason, reason);
        let lost = PoolStatus {
            active: None,
            healthy_mask: 0,
            latency_ms: None,
            switches: 2,
        };
        pool.observe(Some(lost), Some(16));
        pool.observe(Some(lost), Some(17));
        assert_eq!(pool.history[0].at, Some(16));
        assert!(pool.active_id.is_none() && pool.latency_ms.is_none());
        assert_eq!(pool.switches, 2);
        pool.observe(Some(primary), Some(18));
        assert_eq!(pool.history[0].reason, "recovered");
        pool.observe(None, Some(138));
        assert_eq!(pool.checked_at, Some(18));
        assert!(pool.channels.iter().all(|c| c.healthy.is_none()));
        assert_eq!(pool.history[0].reason, "stale");
        for at in 139..200 {
            pool.observe(Some(if at % 2 == 0 { lost } else { primary }), Some(at));
        }
        assert_eq!(pool.history.len(), HISTORY);
        assert_eq!(pool.history[0].at, Some(199));
        assert_eq!(pool.history[HISTORY - 1].at, Some(180));
    }
}
