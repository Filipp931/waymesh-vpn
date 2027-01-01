//! Live operations are mounted on the local owner router only.
mod store;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    time::timeout,
};
use uuid::Uuid;
use waymesh_access::Error;
use waymesh_link::Endpoint;
use waymesh_provision::{Credential, InstallStatus, Target};

use crate::{
    api::{Bearer, Failure},
    control::Control,
    http::App,
};
use store::Identity;
pub use store::Vault;

const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/relay.bin"));
type Reply = Result<Json<Value>, Failure>;

#[derive(Default, Clone)]
pub struct Runtime {
    operation: Arc<Mutex<()>>,
    worker: worker::Worker,
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/vps", get(state))
        .route("/vps/discover", post(discover))
        .route("/vps/install", post(install))
        .route("/vps/remove", post(remove))
        .route("/vps/probe", post(probe))
        .route("/vps/connect", post(connect))
        .route("/vps/disconnect", post(disconnect))
        .route("/vps/export", post(export))
        .route_layer(middleware::from_fn(limit))
}

// The SSH transaction and authenticated probes have independent deadlines.
// Bound slow request bodies separately from potentially long installations.
async fn limit(request: Request, next: Next) -> Result<Response, Failure> {
    let (parts, body) = request.into_parts();
    let bytes = timeout(Duration::from_secs(10), to_bytes(body, 80 * 1024))
        .await
        .map_err(|_| Failure::new(StatusCode::REQUEST_TIMEOUT, "Request timed out."))?
        .map_err(|_| {
            Failure::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Invalid or oversized request.",
            )
        })?;
    timeout(
        Duration::from_secs(390),
        next.run(Request::from_parts(parts, Body::from(bytes))),
    )
    .await
    .map_err(|_| {
        Failure::new(
            StatusCode::GATEWAY_TIMEOUT,
            "Operation timed out. Check status before retrying.",
        )
    })
}

impl App {
    async fn owner<T, F>(&self, owner: Bearer, action: F) -> Result<T, Failure>
    where
        F: FnOnce(&mut Control, &str) -> Result<T, Failure> + Send + 'static,
        T: Send + 'static,
    {
        Ok(self
            .run(move |ctl, now| {
                ctl.access.list_groups(owner.token(), now)?;
                action(ctl, owner.token())
            })
            .await?
            .0)
    }

    fn reserve(&self) -> Result<OwnedMutexGuard<()>, Failure> {
        self.vps.operation.clone().try_lock_owned().map_err(|_| {
            Failure::new(
                StatusCode::CONFLICT,
                "Another VPS operation is in progress.",
            )
        })
    }

    async fn exclusive<T, F>(
        &self,
        owner: Bearer,
        action: F,
    ) -> Result<(OwnedMutexGuard<()>, T), Failure>
    where
        F: FnOnce(&mut Control, &str) -> Result<T, Failure> + Send + 'static,
        T: Send + 'static,
    {
        let app = self.clone();
        self.owner(owner, move |ctl, token| {
            Ok((app.reserve()?, action(ctl, token)?))
        })
        .await
    }
}

async fn state(State(app): State<App>, owner: Bearer) -> Reply {
    let installations = app.owner(owner, |ctl, _| Ok(store::list(&ctl.db)?)).await?;
    let worker = app.vps.worker.0.lock().await;
    let mut snapshot = json!(&*worker);
    snapshot["busy"] = json!(app.vps.operation.try_lock().is_err());
    snapshot["installations"] = json!(installations);
    snapshot["relay_available"] = json!(!RELAY.is_empty());
    snapshot["worker_available"] = json!(waymesh_worker::available());
    Ok(Json(snapshot))
}

fn remote(error: impl ToString) -> Failure {
    Failure::new(StatusCode::BAD_GATEWAY, error)
}
fn ok() -> Reply {
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    server: Ipv4Addr,
    ssh_port: u16,
}

fn check_server(server: Ipv4Addr) -> Result<(), Failure> {
    if !waymesh_link::desktop::supports_server(server) {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            "Use a public VPS IPv4 address outside the tunnel, DNS and probe addresses.",
        ));
    }
    Ok(())
}

async fn discover(State(app): State<App>, owner: Bearer, Json(input): Json<Address>) -> Reply {
    let (_guard, ()) = app.exclusive(owner, |_, _| Ok(())).await?;
    app.vps.worker.idle().await?;
    check_server(input.server)?;
    let fingerprint = waymesh_provision::discover((input.server, input.ssh_port).into())
        .await
        .map_err(remote)?;
    Ok(Json(json!({"fingerprint":fingerprint})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    server: Ipv4Addr,
    ssh_port: u16,
    port: u16,
    fingerprint: String,
    device: bool,
    password: Option<String>,
    private_key: Option<String>,
}

fn credential(password: Option<String>, key: Option<String>) -> Result<Credential, Failure> {
    match (
        password.map(SecretString::from),
        key.map(SecretString::from),
    ) {
        (Some(p), None) if (1..=4096).contains(&p.expose_secret().len()) => {
            Ok(Credential::Password(p))
        }
        (None, Some(k)) if (1..=65536).contains(&k.expose_secret().len()) => {
            Ok(Credential::PrivateKey(k))
        }
        _ => Err(Failure::new(
            StatusCode::BAD_REQUEST,
            "Supply either the root password or an unencrypted SSH key.",
        )),
    }
}

impl Install {
    fn split(self) -> Result<(Identity, Target), Failure> {
        check_server(self.server)?;
        let credential = credential(self.password, self.private_key)?;
        if self.port < 1024
            || self.ssh_port == 0
            || self.port == self.ssh_port
            || self.fingerprint.len() != 50
            || !self
                .fingerprint
                .strip_prefix("SHA256:")
                .is_some_and(|s| STANDARD_NO_PAD.decode(s).is_ok_and(|b| b.len() == 32))
        {
            return Err(Error::Invalid.into());
        }
        let target = Target {
            address: SocketAddr::from((self.server, self.ssh_port)),
            fingerprint: self.fingerprint.clone(),
            credential,
        };
        Ok((
            Identity {
                id: Uuid::new_v4(),
                server: self.server,
                ssh_port: self.ssh_port,
                port: self.port,
                fingerprint: self.fingerprint,
                device: self.device,
            },
            target,
        ))
    }
}

// A dropped HTTP future detaches the task. This keeps the operation lock,
// UUID, credentials and any required rollback alive until a durable result.
async fn detached(operation: impl Future<Output = Reply> + Send + 'static) -> Reply {
    tokio::spawn(operation).await.map_err(|_| Error::Storage)?
}

async fn install(State(app): State<App>, owner: Bearer, Json(input): Json<Install>) -> Reply {
    let owner = app
        .run(move |ctl, now| {
            ctl.access.list_groups(owner.token(), now)?;
            Ok(owner)
        })
        .await?
        .0;
    if RELAY.is_empty() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "This build has no Linux relay payload.",
        ));
    }
    let (identity, target) = input.split()?;
    let guard = app.reserve()?;
    app.vps.worker.idle().await?;
    // Check an input typo before reserving this address. The authenticated
    // SSH connection independently pins this exact fingerprint again.
    if waymesh_provision::discover(target.address)
        .await
        .map_err(remote)?
        != target.fingerprint
    {
        return Err(remote(waymesh_provision::Error::HostKey));
    }
    detached(async move {
        let _guard = guard;
        let (id, endpoint) = app
            .owner(owner, move |ctl, token| {
                Ok(ctl.vault.prepare(&mut ctl.db, token, identity)?)
            })
            .await?;
        let result = deploy(&target, id, &endpoint).await;
        let error = result.as_ref().err().cloned();
        app.complete(move |ctl| store::finish(&mut ctl.db, id, error))
            .await?;
        result.map_err(remote)?;
        Ok(Json(json!({"id":id})))
    })
    .await
}

async fn deploy(target: &Target, id: Uuid, endpoint: &Endpoint) -> Result<(), String> {
    let config = endpoint.config_json().map_err(|e| e.to_string())?;
    let installation = waymesh_provision::install(target, id, endpoint.port, &config, RELAY)
        .await
        .map_err(|e| e.to_string())?;
    verify(installation, endpoint.probe().await, || {
        waymesh_provision::uninstall(target, id)
    })
    .await
}

async fn verify<F: Future<Output = Result<(), waymesh_provision::Error>>>(
    installation: InstallStatus,
    probe: Result<(), waymesh_link::Error>,
    rollback: impl FnOnce() -> F,
) -> Result<(), String> {
    let Err(error) = probe else {
        return Ok(());
    };
    let action = match installation {
        InstallStatus::Unchanged => {
            "Existing installation retained. Check inbound TCP and UDP.".into()
        }
        InstallStatus::Created => match rollback().await {
            Ok(()) => "New installation removed. Check inbound TCP and UDP before retrying.".into(),
            Err(reason) => format!("Removal unconfirmed. {reason}"),
        },
    };
    Err(format!("{error}. {action}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    id: Uuid,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
}

async fn remove(State(app): State<App>, owner: Bearer, Json(input): Json<Remove>) -> Reply {
    let id = input.id;
    let (guard, identity) = app
        .exclusive(owner, move |ctl, token| {
            let record = store::get(&ctl.db, id)?;
            // Authenticate the stored destination before sending fresh credentials.
            ctl.vault.endpoint(token, &record)?;
            Ok(record.identity)
        })
        .await?;
    app.vps.worker.idle().await?;
    let credential = credential(input.password, input.private_key)?;
    if input.fingerprint != identity.fingerprint {
        return Err(Error::Conflict.into());
    }
    let target = Target {
        address: (identity.server, identity.ssh_port).into(),
        fingerprint: identity.fingerprint,
        credential,
    };
    detached(async move {
        let _guard = guard;
        waymesh_provision::uninstall(&target, id)
            .await
            .map_err(remote)?;
        app.complete(move |ctl| store::forget(&mut ctl.db, id))
            .await?;
        ok()
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: Uuid,
}

async fn probe(State(app): State<App>, owner: Bearer, Json(Id { id }): Json<Id>) -> Reply {
    let (_guard, endpoint) = app
        .exclusive(owner, move |ctl, token| {
            Ok(ctl.vault.endpoint(token, &store::get(&ctl.db, id)?)?)
        })
        .await?;
    // A tunnel changes the path to every relay and can block other ports
    // on its own VPS. Never persist such a check as direct reachability.
    app.vps.worker.idle().await?;
    let result = endpoint.probe().await;
    let error = result.as_ref().err().map(ToString::to_string);
    app.complete(move |ctl| store::finish(&mut ctl.db, id, error))
        .await?;
    result.map_err(remote)?;
    ok()
}

fn ready(ctl: &Control, token: &str, id: Uuid, device: bool) -> Result<Endpoint, Failure> {
    let record = store::get(&ctl.db, id)?;
    if record.identity.device != device {
        return Err(Error::Denied.into());
    }
    if record.status != "ready" {
        return Err(Failure::new(
            StatusCode::CONFLICT,
            "Verify the relay before using it.",
        ));
    }
    Ok(ctl.vault.endpoint(token, &record)?)
}

async fn connect(State(app): State<App>, owner: Bearer, Json(Id { id }): Json<Id>) -> Reply {
    let (_guard, endpoint) = app
        .exclusive(owner, move |ctl, token| ready(ctl, token, id, false))
        .await?;
    if !waymesh_worker::available() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            waymesh_worker::Error::Unavailable,
        ));
    }
    app.vps.worker.idle().await?;
    if let Err(reason) = endpoint.probe().await {
        let error = reason.to_string();
        app.complete(move |ctl| store::finish(&mut ctl.db, id, Some(error)))
            .await?;
        return Err(remote(reason));
    }
    app.vps
        .worker
        .start(id, move |shutdown, ready| {
            waymesh_worker::run(endpoint, shutdown, ready)
        })
        .await?;
    ok()
}

async fn disconnect(State(app): State<App>, owner: Bearer, Json(Id { id }): Json<Id>) -> Reply {
    app.owner(owner, |_, _| Ok(())).await?;
    app.vps.worker.disconnect(id).await?;
    ok()
}

async fn export(State(app): State<App>, owner: Bearer, Json(Id { id }): Json<Id>) -> Reply {
    let (_guard, endpoint) = app
        .exclusive(owner, move |ctl, token| ready(ctl, token, id, true))
        .await?;
    Ok(Json(
        json!({"format":"waymesh-client/v1","server":endpoint.server,"port":endpoint.port,"key":endpoint.key.expose_secret()}),
    ))
}
