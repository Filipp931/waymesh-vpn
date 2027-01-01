//! One updater belongs to the console, independent of tabs and the live VPN.
use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify};
use waymesh_geo::{Error, GeoRu, GeoStore, Registrations};
use waymesh_tunnel::split::{Preview, Transport};

use crate::{
    api::{Bearer, Empty, Failure},
    control::now,
    http::App,
    vps,
};

#[cfg(test)]
mod tests;

const DAY: u64 = 24 * 3600;
const MAX_RETRY: u64 = 6 * 3600;

fn clock() -> u64 {
    // Invalid system time never authorizes a direct route.
    now().unwrap_or_default() as u64
}

#[derive(Default)]
struct Model {
    cache: Option<GeoRu>,
    registrations: Option<Registrations>,
    automatic: bool,
    updating: bool,
    error: Option<Error>,
    retry_at: Option<u64>,
    failures: u8,
}

#[derive(Serialize)]
struct Status {
    automatic: bool,
    updating: bool,
    fresh: bool,
    version: Option<u32>,
    ranges: usize,
    checked_at: Option<u64>,
    expires_at: Option<u64>,
    next_check: Option<u64>,
    error: Option<&'static str>,
}

fn error_code(error: Error) -> &'static str {
    match error {
        Error::Invalid | Error::Size | Error::Coverage => "invalid",
        Error::Time => "time",
        Error::Rollback => "rollback",
        Error::Source => "source",
        Error::Disagreement => "disagreement",
        Error::Storage => "storage",
        Error::Integrity => "integrity",
        Error::Busy => "busy",
    }
}

impl Model {
    fn due(&self, now: u64) -> u64 {
        // Recompute after suspend or a clock adjustment.
        if let Some(retry) = self.retry_at {
            return if retry > now.saturating_add(MAX_RETRY) {
                now
            } else {
                retry
            };
        }
        self.cache
            .as_ref()
            .filter(|data| data.is_fresh(now))
            .map_or(now, |data| (data.checked_at() + DAY).min(data.expires_at()))
    }

    fn status(&self, now: u64) -> Status {
        let data = self.cache.as_ref();
        Status {
            automatic: self.automatic,
            updating: self.updating,
            fresh: data.is_some_and(|v| v.is_fresh(now)),
            version: data.map(GeoRu::version),
            ranges: data.map_or(0, |v| v.ranges().len()),
            checked_at: data.map(GeoRu::checked_at),
            expires_at: data.map(GeoRu::expires_at),
            next_check: (self.automatic && !self.updating).then(|| self.due(now).max(now)),
            error: self.error.map(error_code),
        }
    }

    fn request(&mut self, force: bool, now: u64) -> bool {
        if self.updating || !(force || self.automatic && self.due(now) <= now) {
            return false;
        }
        self.updating = true;
        true
    }

    fn finish(&mut self, result: Result<GeoRu, Error>, now: u64) {
        self.updating = false;
        match result {
            Ok(data) => {
                self.cache = Some(data);
                self.error = None;
                self.failures = 0;
                self.retry_at = None;
            }
            Err(error) => {
                // Keep the last authenticated snapshot. Freshness is always
                // checked again at the moment of classification.
                self.error = Some(error);
                let delay = (300_u64 << self.failures).min(MAX_RETRY);
                self.retry_at = Some(now.saturating_add(delay));
                self.failures = (self.failures + 1).min(7);
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Runtime {
    model: Arc<Mutex<Model>>,
    wake: Arc<Notify>,
}

impl Runtime {
    pub(crate) async fn country(&self, ip: std::net::Ipv4Addr) -> Option<String> {
        let model = self.model.lock().await;
        let cache = model.cache.as_ref()?;
        let now = clock();
        if cache.is_fresh(now) && cache.contains(ip) {
            return Some("RU".to_owned());
        }
        model
            .registrations
            .as_ref()?
            .country(cache, ip, now)
            .map(str::to_owned)
    }

    async fn load_registrations(&self, store: &GeoStore) {
        let store = store.clone();
        let hints = tokio::task::spawn_blocking(move || store.registrations())
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        self.model.lock().await.registrations = hints;
    }

    pub async fn initialize(&self, store: &GeoStore, automatic: bool) {
        self.load_registrations(store).await;
        let store = store.clone();
        let cached = tokio::task::spawn_blocking(move || store.load())
            .await
            .unwrap_or(Err(Error::Storage));
        let mut model = self.model.lock().await;
        model.automatic = automatic;
        match cached {
            Ok(data) => model.cache = data,
            Err(error) => model.error = Some(error),
        }
    }

    pub async fn maintain(&self, store: &GeoStore) -> ! {
        self.run(clock, async || {
            let previous = self.model.lock().await.cache.clone();
            let data = store.refresh_after(previous).await?;
            self.load_registrations(store).await;
            Ok(data)
        })
        .await
    }

    async fn run(
        &self,
        clock: impl Fn() -> u64,
        refresh: impl AsyncFn() -> Result<GeoRu, Error>,
    ) -> ! {
        loop {
            let (updating, wait) = {
                let mut model = self.model.lock().await;
                let now = clock();
                model.request(false, now);
                let delay = model.due(now).saturating_sub(now).min(60);
                (model.updating, model.automatic.then_some(delay))
            };
            if updating {
                // No console, worker or model lock during registry or disk I/O.
                let result = refresh().await;
                self.model.lock().await.finish(result, clock());
            } else if let Some(seconds) = wait {
                tokio::select! {
                    _ = self.wake.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(seconds)) => {},
                }
            } else {
                self.wake.notified().await;
            }
        }
    }

    async fn apply(&self, force: bool, automatic: Option<bool>) -> Json<Status> {
        let mut model = self.model.lock().await;
        let now = clock();
        if let Some(enabled) = automatic {
            model.automatic = enabled;
        }
        if model.request(force, now) || automatic.is_some() {
            self.wake.notify_one();
        }
        Json(model.status(now))
    }
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/georu", get(status))
        .route("/georu/refresh", post(refresh))
        .route("/georu/auto", post(automatic))
        .route("/georu/preview", post(preview))
        .layer(DefaultBodyLimit::max(1024))
}

type Reply = Result<Json<Status>, Failure>;

async fn status(State(app): State<App>, owner: Bearer) -> Reply {
    app.owner(owner, |_, _| Ok(())).await?;
    Ok(Json(app.geo.model.lock().await.status(clock())))
}

async fn refresh(State(app): State<App>, owner: Bearer, _: Json<Empty>) -> Reply {
    app.owner(owner, |_, _| Ok(())).await?;
    Ok(app.geo.apply(true, None).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Automatic {
    enabled: bool,
}

async fn automatic(State(app): State<App>, owner: Bearer, Json(input): Json<Automatic>) -> Reply {
    app.owner(owner, |_, _| Ok(())).await?;
    Ok(app.geo.apply(false, Some(input.enabled)).await)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    ip: IpAddr,
    port: NonZeroU16,
    transport: Protocol,
}

#[derive(Serialize)]
struct Classification {
    decision: &'static str,
    status: Status,
}

async fn preview(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Destination>,
) -> Result<Json<Classification>, Failure> {
    let relay = app
        .owner(owner, move |ctl, _| {
            Ok(match input.ip {
                IpAddr::V4(ip) if vps::saved_relay(&ctl.db, ip)? => Some(ip),
                _ => None,
            })
        })
        .await?;
    let transport = match input.transport {
        Protocol::Tcp => Transport::Tcp,
        Protocol::Udp => Transport::Udp,
    };
    let model = app.geo.model.lock().await;
    let now = clock();
    let destination = SocketAddr::new(input.ip, input.port.get());
    let decision =
        Preview::new(model.cache.as_ref(), relay, &[]).classify(destination, transport, now);
    Ok(Json(Classification {
        decision: decision.as_str(),
        status: model.status(now),
    }))
}
