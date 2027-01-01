//! Live operations are mounted on the local owner router only.
mod store;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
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
use waymesh_link::{Endpoint, Method};
use waymesh_provision::{Credential, InstallStatus, Target};
use waymesh_tunnel::MAX_ENDPOINTS;

use crate::{
    api::{Bearer, Failure},
    control::Control,
    http::App,
};
pub use store::Vault;
pub(crate) use store::saved_relay;
use store::{Identity, Measurement};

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
        .route("/vps/batch", post(batch))
        .route("/vps/remove", post(remove))
        .route("/vps/probe", post(probe))
        .route("/vps/connect", post(connect))
        .route("/vps/pool", post(pool))
        .route("/vps/disconnect", post(disconnect))
        .route("/vps/export", post(export))
        .route_layer(middleware::from_fn(limit))
}

// The SSH transaction and authenticated probes have independent deadlines.
// Bound slow request bodies separately from potentially long installations.
async fn limit(request: Request, next: Next) -> Result<Response, Failure> {
    let (parts, body) = request.into_parts();
    let limit = if parts.uri.path().ends_with("/vps/pool") {
        1024
    } else {
        80 * 1024
    };
    let bytes = timeout(Duration::from_secs(10), to_bytes(body, limit))
        .await
        .map_err(|_| Failure::new(StatusCode::REQUEST_TIMEOUT, "Request timed out."))?
        .map_err(|_| {
            Failure::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Invalid or oversized request.",
            )
        })?;
    // Five minutes to begin the last channel, plus that channel's own
    // bounded install, probe and rollback. Never interrupt cleanup.
    let seconds = if parts.uri.path().ends_with("/vps/batch") {
        670
    } else {
        390
    };
    timeout(
        Duration::from_secs(seconds),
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
    snapshot["installations"] = Value::Array(installations);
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

// Serde's default struct visitor also accepts positional arrays. Give the
// derived decoder only map input, retaining duplicate and unknown key checks.
macro_rules! object_only {
    ($input:ty) => {
        impl<'de> Deserialize<'de> for $input {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> serde::de::Visitor<'de> for Object {
                    type Value = $input;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a JSON object")
                    }

                    fn visit_map<M: serde::de::MapAccess<'de>>(
                        self,
                        map: M,
                    ) -> Result<$input, M::Error> {
                        <$input>::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                d.deserialize_map(Object)
            }
        }
    };
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Install {
    server: Ipv4Addr,
    ssh_port: u16,
    port: u16,
    #[serde(default)]
    method: Method,
    fingerprint: String,
    device: bool,
    password: Option<String>,
    private_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Channel {
    port: u16,
    method: Method,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Batch {
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    device: bool,
    password: Option<String>,
    private_key: Option<String>,
    channels: Vec<Channel>,
}

object_only!(Install);
object_only!(Batch);
object_only!(Channel);

impl From<Install> for Batch {
    fn from(input: Install) -> Self {
        Self {
            server: input.server,
            ssh_port: input.ssh_port,
            fingerprint: input.fingerprint,
            device: input.device,
            password: input.password,
            private_key: input.private_key,
            channels: vec![Channel {
                port: input.port,
                method: input.method,
            }],
        }
    }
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

impl Batch {
    fn split(self, batch: bool) -> Result<(Vec<Identity>, Target), Failure> {
        let credential = credential(self.password, self.private_key)?;
        check_server(self.server)?;
        let mut ports = std::collections::HashSet::new();
        if self.ssh_port == 0
            || (batch && self.device)
            || !(1..=16).contains(&self.channels.len())
            || self
                .channels
                .iter()
                .any(|c| c.port < 1024 || c.port == self.ssh_port || !ports.insert(c.port))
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
            self.channels
                .into_iter()
                .map(|channel| Identity {
                    id: Uuid::new_v4(),
                    server: self.server,
                    ssh_port: self.ssh_port,
                    port: channel.port,
                    method: channel.method,
                    fingerprint: self.fingerprint.clone(),
                    device: self.device,
                })
                .collect(),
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
    setup(app, owner, input.into(), false).await
}

async fn batch(State(app): State<App>, owner: Bearer, Json(input): Json<Batch>) -> Reply {
    setup(app, owner, input, true).await
}

async fn setup(app: App, owner: Bearer, input: Batch, batch: bool) -> Reply {
    let deadline = batch.then(|| Instant::now() + Duration::from_secs(300));
    let (guard, token) = app
        .exclusive(owner, |_, token| Ok(SecretString::from(token.to_owned())))
        .await?;
    app.vps.worker.idle().await?;
    if RELAY.is_empty() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "This build has no Linux relay payload.",
        ));
    }
    let (mut identities, target) = input.split(batch)?;
    let (identities, token) = app
        .complete(move |ctl| {
            preflight(ctl, token.expose_secret(), &mut identities)?;
            Ok((identities, token))
        })
        .await?;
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
        run_channels(&app, token, identities, target, deadline, deploy).await
    })
    .await
}

fn preflight(
    ctl: &Control,
    token: &str,
    identities: &mut [Identity],
) -> waymesh_access::Result<()> {
    for identity in identities {
        ctl.vault.existing(&ctl.db, token, identity)?;
    }
    Ok(())
}

// Keep each completed result durable even if a later deployment fails. Never
// reserve a fresh port or change a saved status for a skipped channel.
async fn run_channels(
    app: &App,
    token: SecretString,
    identities: Vec<Identity>,
    target: Target,
    deadline: Option<Instant>,
    mut deploy: impl AsyncFnMut(&Target, Uuid, &Endpoint) -> Deployment,
) -> Reply {
    let mut results = Vec::new();
    let mut stop = None;
    for identity in identities {
        let (port, method) = (identity.port, identity.method);
        let prepared = if stop.is_some() {
            None
        } else {
            let session = token.clone();
            app.complete(move |ctl| {
                // Include any time spent waiting for the database in the
                // budget. Reserve only a channel we are about to attempt.
                let token = session.expose_secret();
                ctl.access.list_groups(token, crate::control::now()?)?;
                if deadline.is_some_and(|until| Instant::now() >= until) {
                    return Ok(None);
                }
                ctl.vault.prepare(&mut ctl.db, token, identity).map(Some)
            })
            .await?
        };
        let Some((id, endpoint)) = prepared else {
            let message = *stop.get_or_insert("Skipped after the five-minute setup window.");
            results.push(json!({"id":null,"port":port,"method":method,
                "status":"failed","error":message,
                "probe_ms":null,"probed_at":null}));
            continue;
        };
        let outcome = deploy(&target, id, &endpoint).await;
        if outcome.halt {
            stop = Some("Skipped after a host or cleanup failure.");
        }
        let record = app
            .complete(move |ctl| {
                store::finish(&mut ctl.db, id, outcome)?;
                store::get(&ctl.db, id)
            })
            .await?;
        if deadline.is_none() {
            if let Some(message) = record.error {
                return Err(remote(message));
            }
            return Ok(Json(json!({"id":id})));
        }
        results.push(record.public());
    }
    Ok(Json(json!({"results":results})))
}

#[derive(PartialEq)]
enum DeploymentStatus {
    Installed,
    Rollback,
    Refused,
}

struct Deployment {
    error: Option<String>,
    probe: Option<Measurement>,
    halt: bool,
    status: DeploymentStatus,
}

impl Deployment {
    fn installed() -> Self {
        Self {
            error: None,
            probe: None,
            halt: false,
            status: DeploymentStatus::Installed,
        }
    }

    fn refused(error: waymesh_provision::Error) -> Self {
        use waymesh_provision::Error::{Cleanup, Port, Service};
        // Never repeat rejected credentials or continue across a possible
        // host change, ambiguous remote state or incomplete cleanup.
        Self {
            error: Some(error.to_string()),
            probe: None,
            halt: !matches!(error, Port | Service),
            status: if error == Cleanup {
                DeploymentStatus::Rollback
            } else {
                DeploymentStatus::Refused
            },
        }
    }
}

async fn measure(endpoint: &Endpoint) -> (Result<(), waymesh_link::Error>, Option<Measurement>) {
    let start = Instant::now();
    let result = endpoint.probe().await;
    let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    (
        result,
        crate::control::now().ok().map(|at| Measurement { ms, at }),
    )
}

async fn deploy(target: &Target, id: Uuid, endpoint: &Endpoint) -> Deployment {
    let Ok(config) = endpoint.config_json() else {
        return Deployment::refused(waymesh_provision::Error::Input);
    };
    let installation =
        match waymesh_provision::install(target, id, endpoint.port, &config, RELAY).await {
            Ok(status) => status,
            Err(error) => return Deployment::refused(error),
        };
    verify_installation(
        installation,
        || measure(endpoint),
        tokio::time::sleep,
        || waymesh_provision::uninstall(target, id),
    )
    .await
}

async fn verify_installation<M, W, F>(
    installation: InstallStatus,
    mut measure: impl FnMut() -> M,
    wait: impl FnOnce(Duration) -> W,
    rollback: impl FnOnce() -> F,
) -> Deployment
where
    M: Future<Output = (Result<(), waymesh_link::Error>, Option<Measurement>)>,
    W: Future<Output = ()>,
    F: Future<Output = Result<(), waymesh_provision::Error>>,
{
    use waymesh_link::Error::{Tcp, Timeout, Udp};

    // Retry both transports together. A partial success from an earlier
    // challenge cannot satisfy this check. Only time the final attempt.
    let mut check = measure().await;
    if matches!(check.0, Err(Tcp | Udp | Timeout)) {
        wait(Duration::from_secs(1)).await;
        check = measure().await;
    }
    let mut outcome = verify(installation, check.0, rollback).await;
    outcome.probe = check.1;
    outcome
}

async fn verify<F: Future<Output = Result<(), waymesh_provision::Error>>>(
    installation: InstallStatus,
    probe: Result<(), waymesh_link::Error>,
    rollback: impl FnOnce() -> F,
) -> Deployment {
    let mut outcome = Deployment::installed();
    let Err(error) = probe else {
        return outcome;
    };
    let action = match installation {
        InstallStatus::Unchanged => {
            "Existing installation retained. Check inbound TCP and UDP.".into()
        }
        InstallStatus::Created => {
            outcome.status = DeploymentStatus::Rollback;
            match rollback().await {
                Ok(()) => {
                    "New installation removed. Check inbound TCP and UDP before retrying.".into()
                }
                Err(reason) => {
                    outcome.halt = true;
                    format!("Removal unconfirmed. {reason}")
                }
            }
        }
    };
    outcome.error = Some(format!("{error}. {action}"));
    outcome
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
        let removal = waymesh_provision::Removal::prepare(&target, id)
            .await
            .map_err(remote)?;
        remove_relay(&app, id, removal.execute()).await
    })
    .await
}

async fn remove_relay(
    app: &App,
    id: Uuid,
    command: impl Future<Output = Result<(), waymesh_provision::Error>>,
) -> Reply {
    app.complete(move |ctl| store::begin_removal(&mut ctl.db, id))
        .await?;
    let result = command.await;
    let error = result.as_ref().err().map(ToString::to_string);
    app.complete(move |ctl| store::finish_removal(&mut ctl.db, id, error))
        .await?;
    result.map_err(|reason| remote(format!("{} {reason}", store::REMOVAL_WARNING)))?;
    ok()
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
    check_relay(&app, id, &endpoint).await?;
    ok()
}

async fn check_relay(app: &App, id: Uuid, endpoint: &Endpoint) -> Result<(), Failure> {
    let (result, probe) = measure(endpoint).await;
    let error = result.as_ref().err().map(ToString::to_string);
    app.complete(move |ctl| store::record_probe(&mut ctl.db, id, error, probe))
        .await?;
    result.map_err(remote)
}

fn ready(ctl: &Control, token: &str, id: Uuid, device: bool) -> Result<Endpoint, Failure> {
    let record = store::get(&ctl.db, id)?;
    if record.identity.device != device {
        return Err(Error::Denied.into());
    }
    if record.status != "ready" || !record.confirmed {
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
    launch(&app, vec![id], vec![endpoint], worker::Mode::Priority).await
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Pool {
    ids: Vec<Uuid>,
    #[serde(deserialize_with = "pool_mode")]
    mode: worker::Mode,
}

object_only!(Pool);

// Serde enums also accept object syntax. Only a mode name is valid here.
fn pool_mode<'de, D: serde::Deserializer<'de>>(input: D) -> Result<worker::Mode, D::Error> {
    use serde::de::IntoDeserializer;
    worker::Mode::deserialize(String::deserialize(input)?.into_deserializer())
}

fn resolve_pool(ctl: &Control, token: &str, ids: &[Uuid]) -> Result<Vec<Endpoint>, Failure> {
    if !(2..=MAX_ENDPOINTS).contains(&ids.len())
        || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id))
    {
        return Err(Error::Invalid.into());
    }
    let endpoints = ids
        .iter()
        .map(|&id| ready(ctl, token, id, false))
        .collect::<Result<Vec<_>, _>>()?;
    waymesh_tunnel::validate_pool(&endpoints).map_err(|_| Error::Invalid)?;
    Ok(endpoints)
}

async fn pool(
    State(app): State<App>,
    owner: Bearer,
    Json(Pool { ids, mode }): Json<Pool>,
) -> Reply {
    let (_guard, (ids, endpoints)) = app
        .exclusive(owner, move |ctl, token| {
            let endpoints = resolve_pool(ctl, token, &ids)?;
            Ok((ids, endpoints))
        })
        .await?;
    launch(&app, ids, endpoints, mode).await
}

async fn launch(app: &App, ids: Vec<Uuid>, endpoints: Vec<Endpoint>, mode: worker::Mode) -> Reply {
    app.vps.worker.idle().await?;
    if !waymesh_worker::available() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            waymesh_worker::Error::Unavailable,
        ));
    }
    // Keep the original direct check for one channel. The pool must still
    // start with a failed primary, so the worker probes all candidates.
    if let [endpoint] = &endpoints[..] {
        check_relay(app, ids[0], endpoint).await?;
    }
    app.vps
        .worker
        .start(ids, mode, move |shutdown, ready, reports| {
            waymesh_worker::run_pool(endpoints, mode.into(), shutdown, ready, reports)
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
    let mut profile = json!({"format":"waymesh-client/v1","server":endpoint.server,"port":endpoint.port,"key":endpoint.key.expose_secret()});
    if endpoint.method != Method::Aes256Gcm {
        profile["format"] = json!("waymesh-client/v2");
        profile["method"] = json!(endpoint.method);
    }
    Ok(Json(profile))
}
