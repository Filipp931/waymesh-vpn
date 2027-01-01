//! Only the worker can confirm activation and exit. Health reports never
//! release the session lease or alter saved direct probe results.
use std::{collections::VecDeque, sync::Arc, time::Duration};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, oneshot, watch},
    time::timeout,
};
use uuid::Uuid;
use waymesh_access::Error;
use waymesh_tunnel::{MAX_ENDPOINTS, PoolMode, PoolStatus};
use waymesh_worker::Error as WorkerError;

use crate::{api::Failure, control::now};

const STALE: Duration = Duration::from_secs(120);
const HISTORY: usize = 20;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    Quality,
    Priority,
    RoundRobin,
}

impl From<Mode> for PoolMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Quality => Self::Quality,
            Mode::Priority => Self::Priority,
            Mode::RoundRobin => Self::RoundRobin,
        }
    }
}

#[derive(Serialize)]
struct Channel {
    id: Uuid,
    healthy: Option<bool>,
}

#[derive(Serialize)]
struct Event {
    at: Option<i64>,
    reason: &'static str,
    from_id: Option<Uuid>,
    to_id: Option<Uuid>,
}

#[derive(Serialize)]
struct Pool {
    mode: Mode,
    active_id: Option<Uuid>,
    checked_at: Option<i64>,
    latency_ms: Option<u16>,
    switches: u32,
    channels: Vec<Channel>,
    history: VecDeque<Event>,
}

impl Pool {
    fn new(ids: Vec<Uuid>, mode: Mode) -> Self {
        Self {
            mode,
            active_id: None,
            checked_at: None,
            latency_ms: None,
            switches: 0,
            channels: ids
                .into_iter()
                .map(|id| Channel { id, healthy: None })
                .collect(),
            history: VecDeque::new(),
        }
    }

    fn observe(&mut self, status: Option<PoolStatus>, at: Option<i64>) {
        let from_id = self.active_id;
        let to_id = status
            .and_then(|s| s.active)
            .and_then(|i| self.channels.get(usize::from(i)))
            .map(|c| c.id);
        let mut lost = false;
        let mut restored = false;
        for (i, channel) in self.channels.iter_mut().enumerate() {
            let healthy = status.map(|s| s.healthy_mask & (1 << i) != 0);
            lost |= channel.healthy == Some(true) && healthy == Some(false);
            restored |= channel.healthy == Some(false) && healthy == Some(true);
            channel.healthy = healthy;
        }
        let reason = match (from_id, to_id) {
            _ if status.is_none() => "stale",
            (_, None) => "outage",
            (None, Some(_)) if self.history.is_empty() => "selected",
            (None, Some(_)) => "recovered",
            (Some(old), Some(new)) if old != new => {
                if self
                    .channels
                    .iter()
                    .any(|c| c.id == old && c.healthy == Some(false))
                {
                    "failover"
                } else {
                    match self.mode {
                        Mode::Quality => "quality",
                        Mode::Priority => "priority",
                        Mode::RoundRobin => "round_robin",
                    }
                }
            }
            _ if lost => "degraded",
            _ if restored => "restored",
            _ => "",
        };
        if let Some(status) = status {
            self.checked_at = at;
            self.switches = status.switches;
        }
        self.active_id = to_id;
        self.latency_ms = status.and_then(|s| s.latency_ms);
        if reason.is_empty()
            || (to_id.is_none() && self.history.front().is_some_and(|e| e.reason == reason))
        {
            return;
        }
        self.history.push_front(Event {
            at,
            reason,
            from_id,
            to_id,
        });
        self.history.truncate(HISTORY);
    }
}

#[derive(Default, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Phase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Outage,
    Disconnecting,
    Failed,
}

type Reply = Result<(), Failure>;
type Answer = oneshot::Sender<Reply>;

#[derive(Default, Serialize)]
pub(super) struct State {
    // Stable disconnect handle even during an outage. Pool.active_id follows routing.
    active_id: Option<Uuid>,
    pool: Option<Pool>,
    connection: Phase,
    error: Option<String>,
    #[serde(skip)]
    stop: Option<oneshot::Sender<()>>,
    #[serde(skip)]
    stopped: Option<Answer>,
}

impl State {
    fn observe(&mut self, status: Option<PoolStatus>, at: Option<i64>) {
        if self.connection == Phase::Disconnecting {
            return;
        }
        self.connection = if status.is_some_and(|s| s.active.is_some()) {
            Phase::Connected
        } else {
            Phase::Outage
        };
        if let Some(pool) = &mut self.pool {
            pool.observe(status, at);
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Worker(pub Arc<Mutex<State>>);

impl Worker {
    pub async fn idle(&self) -> Reply {
        if self.0.lock().await.active_id.is_some() {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "Disconnect the current tunnel first.",
            ));
        }
        Ok(())
    }

    pub async fn start<F, Fut>(&self, ids: Vec<Uuid>, mode: Mode, run: F) -> Reply
    where
        F: FnOnce(
                oneshot::Receiver<()>,
                oneshot::Sender<()>,
                watch::Sender<Option<PoolStatus>>,
            ) -> Fut
            + Send
            + 'static,
        Fut: Future<Output = Result<(), WorkerError>> + Send + 'static,
    {
        if !(1..=MAX_ENDPOINTS).contains(&ids.len()) {
            return Err(Error::Invalid.into());
        }
        let (stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (reports, mut changes) = watch::channel(None);
        let (answer, reply) = oneshot::channel();
        let state = self.0.clone();
        {
            let mut current = state.lock().await;
            if current.active_id.is_some() {
                return Err(Error::Conflict.into());
            }
            *current = State {
                active_id: Some(ids[0]),
                pool: (ids.len() > 1).then(|| Pool::new(ids, mode)),
                connection: Phase::Connecting,
                stop: Some(stop),
                ..State::default()
            };
        }
        tokio::spawn(async move {
            let mut task = tokio::spawn(async move { run(shutdown, ready, reports).await });
            let mut pending = Some(answer);
            let result = tokio::select! {
                biased;
                result = &mut task => result,
                signal = timeout(Duration::from_secs(120), signal) => {
                    let mut current = state.lock().await;
                    if current.connection == Phase::Connecting {
                        let initial = *changes.borrow_and_update();
                        if matches!(signal, Ok(Ok(()))) && initial.is_some() {
                            current.observe(initial, now().ok());
                            let _ = pending.take().unwrap().send(Ok(()));
                        } else {
                            current.connection = Phase::Disconnecting;
                            current.error = Some(if signal.is_err() {
                                "Windows tunnel startup timed out.".into()
                            } else {
                                WorkerError::Pipe.to_string()
                            });
                            if let Some(stop) = current.stop.take() {
                                let _ = stop.send(());
                            }
                        }
                    }
                    drop(current);
                    // A missing report must not claim connectivity or turn off
                    // protection. Keep waiting for recovery or explicit teardown.
                    loop {
                        let change = tokio::select! {
                            biased;
                            result = &mut task => break result,
                            event = timeout(STALE, changes.changed()) => event,
                        };
                        let mut current = state.lock().await;
                        if matches!(current.connection, Phase::Connected | Phase::Outage) {
                            let status = if matches!(change, Ok(Ok(()))) {
                                *changes.borrow_and_update()
                            } else {
                                None
                            };
                            current.observe(status, now().ok());
                        }
                        drop(current);
                        if matches!(change, Ok(Err(_))) {
                            break task.await;
                        }
                    }
                }
            };
            let mut current = state.lock().await;
            let error = match result {
                Ok(Ok(())) if current.connection == Phase::Disconnecting => current.error.take(),
                Ok(Err(err)) => Some(err.to_string()),
                _ => Some(WorkerError::Tunnel.to_string()),
            };
            if let Some(sender) = pending {
                let reason = error.as_deref().unwrap_or("Connection cancelled.");
                let _ = sender.send(Err(Failure::new(StatusCode::BAD_GATEWAY, reason)));
            }
            if let Some(sender) = current.stopped.take() {
                let _ = sender.send(match error.as_ref() {
                    Some(err) => Err(Failure::new(StatusCode::BAD_GATEWAY, err)),
                    None => Ok(()),
                });
            }
            *current = State {
                connection: if error.is_some() {
                    Phase::Failed
                } else {
                    Phase::Disconnected
                },
                error,
                ..State::default()
            };
        });
        reply.await.map_err(|_| Error::Storage)?
    }

    pub async fn disconnect(&self, id: Uuid) -> Reply {
        let (answer, reply) = oneshot::channel();
        {
            let mut current = self.0.lock().await;
            if current.active_id != Some(id) {
                return Err(Error::Conflict.into());
            }
            let stop = current.stop.take().ok_or(Error::Conflict)?;
            current.connection = Phase::Disconnecting;
            current.stopped = Some(answer);
            let _ = stop.send(());
        }
        timeout(Duration::from_secs(30), reply)
            .await
            .map_err(|_| {
                Failure::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Still waiting for the worker to stop.",
                )
            })?
            .map_err(|_| Error::Storage)?
    }
}

#[cfg(test)]
mod tests;
