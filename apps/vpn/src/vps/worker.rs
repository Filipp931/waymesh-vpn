//! The worker owns OS changes. Connection state reflects its readiness and
//! termination signals, never a successful spawn or a relay probe alone.
use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use serde::Serialize;
use tokio::{
    sync::{Mutex, oneshot},
    time::timeout,
};
use uuid::Uuid;
use waymesh_access::Error;
use waymesh_worker::Error as WorkerError;

use crate::api::Failure;

#[derive(Default, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Phase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Failed,
}

type Reply = Result<(), Failure>;
type Answer = oneshot::Sender<Reply>;

#[derive(Default, Serialize)]
pub(super) struct State {
    pub active_id: Option<Uuid>,
    connection: Phase,
    error: Option<String>,
    #[serde(skip)]
    stop: Option<oneshot::Sender<()>>,
    #[serde(skip)]
    stopped: Option<Answer>,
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

    pub async fn start<F, Fut>(&self, id: Uuid, run: F) -> Reply
    where
        F: FnOnce(oneshot::Receiver<()>, oneshot::Sender<()>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), WorkerError>> + Send + 'static,
    {
        let (stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let (answer, reply) = oneshot::channel();
        let state = self.0.clone();
        {
            let mut current = state.lock().await;
            if current.active_id.is_some() {
                return Err(Error::Conflict.into());
            }
            *current = State {
                active_id: Some(id),
                connection: Phase::Connecting,
                stop: Some(stop),
                ..State::default()
            };
        }
        tokio::spawn(async move {
            let mut task = tokio::spawn(async move { run(shutdown, ready).await });
            let mut pending = Some(answer);
            let result = tokio::select! {
                biased;
                result = &mut task => result,
                signal = timeout(Duration::from_secs(120), signal) => {
                    let mut current = state.lock().await;
                    if current.connection == Phase::Connecting {
                        if matches!(signal, Ok(Ok(()))) {
                            current.connection = Phase::Connected;
                            let _ = pending.take().unwrap().send(Ok(()));
                        } else if signal.is_err() {
                            current.connection = Phase::Disconnecting;
                            current.error = Some("Windows tunnel startup timed out.".into());
                            if let Some(stop) = current.stop.take() {
                                let _ = stop.send(());
                            }
                        }
                    }
                    drop(current);
                    task.await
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
mod tests {
    use super::*;

    #[tokio::test]
    async fn readiness_and_disconnect_follow_worker_signals() {
        let worker = Worker::default();
        let id = Uuid::new_v4();
        let (started, waiting) = oneshot::channel();
        let (proceed, prompt) = oneshot::channel();
        let other = worker.clone();
        let join = tokio::spawn(async move {
            other
                .start(id, |shutdown, ready| async move {
                    let _ = started.send(());
                    prompt.await.unwrap();
                    let _ = ready.send(());
                    shutdown.await.unwrap();
                    Ok(())
                })
                .await
        });
        waiting.await.unwrap();
        assert_eq!(worker.0.lock().await.connection, Phase::Connecting);
        proceed.send(()).unwrap();
        assert!(join.await.unwrap().is_ok());
        assert_eq!(worker.0.lock().await.connection, Phase::Connected);
        assert!(worker.disconnect(Uuid::new_v4()).await.is_err());
        assert!(worker.disconnect(id).await.is_ok());
        assert_eq!(worker.0.lock().await.connection, Phase::Disconnected);
        assert!(
            worker
                .start(id, |_, _| async { Err(WorkerError::Consent) })
                .await
                .is_err()
        );
        assert_eq!(worker.0.lock().await.connection, Phase::Failed);
        assert!(worker.idle().await.is_ok());
    }
}
