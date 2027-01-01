use super::*;

#[path = "../../../../crates/geo/tests/support/mod.rs"]
mod support;

const NOW: u64 = 1_798_900_000;

#[test]
fn daily_checks_survive_restart_and_failures_never_renew_data() {
    let cache = support::synthetic(NOW);
    let expiry = cache.expires_at();
    let mut model = Model {
        automatic: true,
        cache: Some(cache.clone()),
        ..Model::default()
    };
    assert!(!model.request(false, NOW + DAY - 1));
    assert!(model.request(false, NOW + DAY));
    assert!(!model.request(true, NOW + DAY));
    model.finish(Err(Error::Source), NOW + DAY);
    let status = model.status(NOW + DAY);
    assert_eq!(status.next_check, Some(NOW + DAY + 300));
    assert_eq!(status.error, Some("source"));
    assert_eq!(status.checked_at, Some(NOW));
    assert_eq!(status.ranges, cache.ranges().len());
    assert!(status.fresh);
    assert!(!model.request(false, NOW + DAY + 299));
    // A manual retry bypasses backoff without racing the automatic check.
    assert!(model.request(true, NOW + DAY + 299));
    assert!(!model.request(false, NOW + DAY + 300));
    model.finish(Err(Error::Disagreement), NOW + DAY + 301);
    let mut next = NOW + DAY + 901;
    assert_eq!(model.due(NOW + DAY + 302), next);
    for delay in [1200, 2400, 4800, 9600, 19200, MAX_RETRY, MAX_RETRY] {
        assert!(model.request(false, next));
        model.finish(Err(Error::Source), next);
        assert_eq!(model.due(next), next + delay);
        next += delay;
    }
    assert_eq!(model.cache.as_ref(), Some(&cache));
    assert!(!model.status(expiry).fresh);
    assert!(!model.status(NOW - 1).fresh);
    assert!(model.request(true, expiry));
    model.finish(Ok(support::synthetic(expiry)), expiry);
    assert_eq!(model.status(expiry).error, None);
    assert_eq!(model.status(expiry).next_check, Some(expiry + DAY));
    assert_eq!(model.failures, 0);
}

#[test]
fn late_recheck_never_postpones_refresh_past_expiry() {
    let cache = support::synthetic(NOW);
    let expires = cache.expires_at();
    let late = expires - 20;
    let mut frame = cache.encode();
    frame[12..20].copy_from_slice(&late.to_be_bytes());
    let mut model = Model {
        automatic: true,
        cache: Some(GeoRu::decode(&frame).unwrap()),
        ..Model::default()
    };
    assert_eq!(model.due(late), expires);
    assert!(!model.request(false, expires - 1));
    assert!(model.request(false, expires));
}

#[tokio::test]
async fn requests_coalesce_and_readers_continue_during_a_slow_update() {
    let runtime = Runtime::default();
    let started = Notify::new();
    let finish = Notify::new();
    let calls = std::cell::Cell::new(0);
    let refresh = async || {
        calls.set(calls.get() + 1);
        started.notify_one();
        finish.notified().await;
        Ok(support::synthetic(NOW))
    };
    let actions = async {
        assert!(runtime.apply(false, Some(true)).await.updating);
        started.notified().await;
        let (one, two) = tokio::join!(runtime.apply(true, None), runtime.apply(true, None));
        assert!(one.updating && two.updating);
        let off = runtime.apply(false, Some(false)).await;
        assert!(off.updating && !off.automatic);
        finish.notify_one();
        tokio::task::yield_now().await;
        let status = runtime.model.lock().await.status(NOW);
        assert!(status.fresh && !status.updating);
        assert_eq!(status.next_check, None);
        assert_eq!(calls.get(), 1);
    };
    tokio::select! {
        biased;
        never = runtime.run(|| NOW, refresh) => match never {},
        _ = actions => {},
    }
}

#[tokio::test]
async fn invalid_cache_does_not_prevent_manual_mode_or_start_a_download() {
    let runtime = Runtime::default();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("broken");
    std::fs::write(&path, "broken").unwrap();
    runtime.initialize(&GeoStore::new(path), false).await;
    let status = runtime.model.lock().await.status(NOW);
    assert_eq!(status.error, Some("storage"));
    assert!(status.next_check.is_none() && !status.fresh && !status.updating);
}
