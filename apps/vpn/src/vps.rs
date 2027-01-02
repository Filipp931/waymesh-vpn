//! Live operations are mounted on the local owner router only.
mod channel;
mod plans;
mod store;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, LazyLock},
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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    time::timeout,
};
use uuid::Uuid;
use waymesh_access::Error;
use waymesh_engine::{ChannelEndpoint as Endpoint, Protocol};
use waymesh_provision::{Credential, InstallStatus, Target};
use waymesh_tunnel::MAX_ENDPOINTS;

use crate::{
    api::{Bearer, Failure},
    control::Control,
    http::App,
};
use channel::{Method, ProbeError, Relay};
pub use store::Vault;
pub(crate) use store::saved_relay;
use store::{Identity, Measurement, Prepared, Role};

static RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/relay.bin"));
static RELAY_DIGEST: LazyLock<[u8; 32]> = LazyLock::new(|| Sha256::digest(RELAY).into());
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
        .route("/pro/access", post(inventory::access))
        .route("/pro/key", post(inventory::key))
        .route("/pro/zone", post(inventory::zone))
        .route("/vps/save-plan", post(save_plan))
        .route("/vps/preflight", post(inspect::check))
        .route("/vps/trial-options", post(trial::options))
        .route("/vps/trial", post(trial::start))
        .route("/vps/trial-cleanup", post(trial::cleanup))
        .route("/vps/dependencies", post(inspect::dependencies))
        .route("/vps/install", post(install))
        .route("/vps/change", post(change::start))
        .route("/vps/reconcile", post(change::reconcile))
        .route("/vps/batch", post(batch))
        .route("/vps/forget-plan", post(forget_plan))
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
    } else if parts.uri.path().ends_with("/vps/install") {
        // A fresh inventory, deployment and a possible rollback.
        550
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
    let operation = app.vps.operation.clone();
    let (installations, drafts, trials, busy) = app
        .owner(owner, move |ctl, _| {
            Ok((
                store::list(&ctl.db)?,
                plans::public(&ctl.db)?,
                trial::pending(&ctl.db)?,
                operation.try_lock().is_err(),
            ))
        })
        .await?;
    let worker = app.vps.worker.0.lock().await;
    let mut snapshot = json!(&*worker);
    snapshot["busy"] = json!(busy);
    snapshot["trial_pending"] = json!(trials);
    snapshot["installations"] = Value::Array(installations);
    snapshot["drafts"] = Value::Array(drafts);
    snapshot["relay_available"] = json!(!RELAY.is_empty());
    snapshot["relay_bytes"] = json!(RELAY.len());
    snapshot["methods"] = json!(channel::catalog());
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

mod change;
mod inspect;
mod inventory;
#[path = "pro.rs"]
pub(crate) mod pro;
mod trial;

#[derive(Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    #[default]
    Direct,
    Entry,
    Exit,
}

fn kind<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Kind, D::Error> {
    use serde::de::IntoDeserializer;
    Kind::deserialize(String::deserialize(input)?.into_deserializer())
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Install {
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
    server: Ipv4Addr,
    ssh_port: u16,
    port: u16,
    #[serde(default)]
    method: Method,
    #[serde(default, deserialize_with = "kind")]
    role: Kind,
    source: Option<Ipv4Addr>,
    exit_id: Option<Uuid>,
    setup_id: Option<Uuid>,
    resume_id: Option<Uuid>,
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
    setup_id: Option<Uuid>,
    resume_id: Option<Uuid>,
    #[serde(skip)]
    route: (Kind, Option<Ipv4Addr>, Option<Uuid>),
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct SavePlan {
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    channels: Vec<Channel>,
    setup: Settings,
    replace_id: Option<Uuid>,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Settings {
    device: bool,
    batch: bool,
    #[serde(deserialize_with = "kind")]
    role: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_id: Option<Uuid>,
}

impl Serialize for Settings {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Settings::serialize(self, serializer)
    }
}

object_only!(Settings);
object_only!(SavePlan);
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
            route: (input.role, input.source, input.exit_id),
            setup_id: input.setup_id,
            resume_id: input.resume_id,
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

fn ssh_target(
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
) -> Result<Target, Failure> {
    let credential = credential(password, private_key)?;
    check_host(server, ssh_port, &fingerprint)?;
    Ok(Target {
        address: SocketAddr::from((server, ssh_port)),
        fingerprint,
        credential,
    })
}

fn check_host(server: Ipv4Addr, ssh_port: u16, fingerprint: &str) -> Result<(), Failure> {
    check_server(server)?;
    if ssh_port == 0
        || fingerprint.len() != 50
        || !fingerprint
            .strip_prefix("SHA256:")
            .is_some_and(|s| STANDARD_NO_PAD.decode(s).is_ok_and(|b| b.len() == 32))
    {
        return Err(Error::Invalid.into());
    }
    Ok(())
}

fn check_source(server: Ipv4Addr, source: Ipv4Addr) -> Result<(), Failure> {
    if !waymesh_link::public_ipv4(server) || !waymesh_link::public_ipv4(source) || source == server
    {
        return Err(Error::Invalid.into());
    }
    check_server(source)
}

impl Batch {
    fn split(self, batch: bool) -> Result<(Vec<Identity>, Target), Failure> {
        let target = ssh_target(
            self.server,
            self.ssh_port,
            self.fingerprint,
            self.password,
            self.private_key,
        )?;
        let settings = Settings {
            device: self.device,
            batch,
            role: self.route.0,
            source: self.route.1,
            exit_id: self.route.2,
        };
        let ids = settings.identities(
            self.server,
            self.ssh_port,
            &target.fingerprint,
            self.channels,
        )?;
        Ok((ids, target))
    }
}

impl Settings {
    fn identities(
        self,
        server: Ipv4Addr,
        ssh_port: u16,
        fingerprint: &str,
        channels: Vec<Channel>,
    ) -> Result<Vec<Identity>, Failure> {
        let batch = self.batch;
        let role = match (self.role, self.source, self.exit_id) {
            (Kind::Direct, None, None) => Role::Direct,
            (Kind::Entry, None, Some(exit_id))
                if !batch && !exit_id.is_nil() && waymesh_link::public_ipv4(server) =>
            {
                Role::Entry { exit_id }
            }
            (Kind::Exit, Some(source), None) if !batch && !self.device => {
                check_source(server, source)?;
                Role::Exit {
                    source,
                    entry_id: None,
                }
            }
            _ => return Err(Error::Invalid.into()),
        };
        let mut ports = std::collections::HashSet::new();
        if (batch && self.device)
            || (!batch && channels.len() != 1)
            || !(1..=16).contains(&channels.len())
            || channels.iter().any(|c| {
                c.port < 1024
                    || c.port == ssh_port
                    || !ports.insert(c.port)
                    || !c.method.supports(role, self.device)
            })
        {
            return Err(Error::Invalid.into());
        }
        Ok(channels
            .into_iter()
            .map(|channel| Identity {
                id: Uuid::new_v4(),
                server,
                ssh_port,
                port: channel.port,
                method: channel.method,
                fingerprint: fingerprint.to_owned(),
                device: self.device,
                role,
            })
            .collect())
    }
}

// A dropped HTTP future detaches the task. This keeps the operation lock,
// UUID, credentials and any required rollback alive until a durable result.
async fn detached(operation: impl Future<Output = Reply> + Send + 'static) -> Reply {
    tokio::spawn(operation).await.map_err(|_| Error::Storage)?
}

async fn install(State(app): State<App>, owner: Bearer, Json(mut input): Json<Install>) -> Reply {
    let pro = input.pro.take();
    setup(app, owner, input.into(), false, pro).await
}

async fn batch(State(app): State<App>, owner: Bearer, Json(input): Json<Batch>) -> Reply {
    setup(app, owner, input, true, None).await
}

// This local checkpoint is separate from the read-only SSH inventory. Its
// schema cannot accept login credentials, package consent or a connect flag.
async fn save_plan(State(app): State<App>, owner: Bearer, Json(input): Json<SavePlan>) -> Reply {
    let (_guard, token) = app
        .exclusive(owner, |_, token| Ok(SecretString::from(token.to_owned())))
        .await?;
    app.vps.worker.idle().await?;
    check_host(input.server, input.ssh_port, &input.fingerprint)?;
    let mut ids = input.setup.identities(
        input.server,
        input.ssh_port,
        &input.fingerprint,
        input.channels,
    )?;
    let id = app
        .complete(move |ctl| {
            ctl.access
                .list_groups(token.expose_secret(), crate::control::now()?)?;
            if let Some(pro) = input.pro {
                if input.setup.batch || input.replace_id.is_some() {
                    return Err(Error::Conflict);
                }
                pro.check_setup(ctl, token.expose_secret(), &ids)?;
            }
            let (ports, _) = preflight(ctl, token.expose_secret(), &mut ids)?;
            if ports.iter().any(|port| port.id.is_some()) {
                return Err(Error::Conflict);
            }
            plans::save_setup(&mut ctl.db, &ids, input.setup, input.replace_id)
        })
        .await?;
    Ok(Json(json!({"id": id})))
}

async fn forget_plan(State(app): State<App>, owner: Bearer, Json(Id { id }): Json<Id>) -> Reply {
    let (_guard, ()) = app
        .exclusive(owner, |ctl, _| Ok(change::ensure_clean(&ctl.db)?))
        .await?;
    app.vps.worker.idle().await?;
    app.complete(move |ctl| plans::forget(&mut ctl.db, id))
        .await?;
    ok()
}

async fn setup(
    app: App,
    owner: Bearer,
    input: Batch,
    batch: bool,
    pro: Option<pro::StepGuard>,
) -> Reply {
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
    let resume_id = input.resume_id;
    let setup_id = input.setup_id;
    let (mut identities, target) = input.split(batch)?;
    let (identities, token, ports, saved, draft) = app
        .complete(move |ctl| {
            if let Some(pro) = pro {
                pro.check_install(ctl, token.expose_secret(), &identities, setup_id, resume_id)?;
            }
            let (ports, saved) = preflight(ctl, token.expose_secret(), &mut identities)?;
            let draft =
                plans::for_install(&ctl.db, &identities, &ports, batch, resume_id, setup_id)?;
            Ok((identities, token, ports, saved, draft))
        })
        .await?;
    // Never trust a snapshot supplied by the UI. The library pins the host
    // before each login and rechecks ownership and ports under a remote lock.
    let protocols: Vec<_> = identities
        .iter()
        .filter_map(|id| Some((id.port, id.method.protocol()?)))
        .collect();
    let mut report =
        waymesh_provision::preflight_with_protocols(&target, &ports, RELAY.len(), &protocols)
            .await
            .map_err(remote)?;
    inspect::protect(&mut report, &saved);
    inspect::require_ready(&report).map_err(remote)?;
    detached(async move {
        let _guard = guard;
        run_channels(&app, token, identities, target, deadline, draft, deploy).await
    })
    .await
}

fn preflight(
    ctl: &Control,
    token: &str,
    identities: &mut [Identity],
) -> waymesh_access::Result<(Vec<waymesh_provision::PortRequest>, store::Saved)> {
    change::ensure_clean(&ctl.db)?;
    let mut ports = Vec::with_capacity(identities.len());
    let first = identities.first().ok_or(Error::Invalid)?;
    let saved = ctl.vault.host(
        &ctl.db,
        token,
        first.server,
        first.ssh_port,
        &first.fingerprint,
    )?;
    for identity in identities {
        ports.push(ctl.vault.port_request(&ctl.db, token, identity)?);
    }
    Ok((ports, saved))
}

// Keep each completed result durable even if a later deployment fails. Never
// reserve a fresh port or change a saved status for a skipped channel.
async fn run_channels(
    app: &App,
    token: SecretString,
    identities: Vec<Identity>,
    target: Target,
    deadline: Option<Instant>,
    draft: Option<plans::Draft>,
    mut deploy: impl AsyncFnMut(&Target, Uuid, &Prepared) -> Deployment,
) -> Reply {
    // A restart before the first reservation must still retain the order,
    // ports and methods. The draft carries neither SSH secrets nor relay keys.
    let mut single_setup = None;
    let draft_id = if let Some(draft) = draft {
        if deadline.is_none() {
            single_setup = Some(draft.id);
        }
        let session = token.clone();
        Some(
            app.complete(move |ctl| {
                ctl.access
                    .list_groups(session.expose_secret(), crate::control::now()?)?;
                draft.start(&mut ctl.db)
            })
            .await?,
        )
    } else {
        None
    };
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
                ctl.vault
                    .reserve_planned(&mut ctl.db, token, identity, single_setup)
                    .map(Some)
            })
            .await?
        };
        let Some((id, plan)) = prepared else {
            let message = *stop.get_or_insert("Skipped after the five-minute setup window.");
            results.push(json!({"id":null,"port":port,"method":method,
                "status":"failed","error":message,
                "probe_ms":null,"probed_at":null}));
            continue;
        };
        let outcome = deploy(&target, id, &plan).await;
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
    if let Some(id) = draft_id
        && results.iter().all(|r| r["status"] == "ready")
    {
        app.complete(move |ctl| plans::forget(&mut ctl.db, id))
            .await?;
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

type ProbeResult = (Result<(), ProbeError>, Option<Measurement>);

async fn measure(endpoint: &Endpoint) -> ProbeResult {
    let start = Instant::now();
    let result = match endpoint {
        Endpoint::Shadowsocks(ss) => ss.probe().await.map_err(ProbeError::from),
        Endpoint::Vless(client) => client
            .probe()
            .await
            .map_err(|_| ProbeError::Engine(client.protocol)),
    };
    let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    (
        result,
        crate::control::now().ok().map(|at| Measurement { ms, at }),
    )
}

async fn deploy(target: &Target, id: Uuid, plan: &Prepared) -> Deployment {
    let port = plan.endpoint.address().port();
    let result = if plan.verify_only {
        waymesh_provision::verify_installed(target, id, port, &plan.config, RELAY).await
    } else {
        waymesh_provision::install(target, id, port, &plan.config, RELAY).await
    };
    let installation = match result {
        Ok(status) => status,
        Err(error) => return Deployment::refused(error),
    };
    verify_installation(
        installation,
        plan.exit,
        || measure(&plan.endpoint),
        tokio::time::sleep,
        || waymesh_provision::uninstall(target, id),
    )
    .await
}

async fn verify_installation<M, W, F>(
    installation: InstallStatus,
    exit: bool,
    mut measure: impl FnMut() -> M,
    wait: impl FnOnce(Duration) -> W,
    rollback: impl FnOnce() -> F,
) -> Deployment
where
    M: Future<Output = ProbeResult>,
    W: Future<Output = ()>,
    F: Future<Output = Result<(), waymesh_provision::Error>>,
{
    if exit {
        // Only A is allowed to contact B. The SSH installer has verified
        // ownership of both local sockets, not the end-to-end path.
        return Deployment::installed();
    }

    // Retry both transports together. A partial success from an earlier
    // challenge cannot satisfy this check. Only time the final attempt.
    let mut check = measure().await;
    if check.0.as_ref().is_err_and(ProbeError::retry) {
        wait(Duration::from_secs(1)).await;
        check = measure().await;
    }
    let mut outcome = verify(installation, check.0, rollback).await;
    outcome.probe = check.1;
    outcome
}

async fn verify<F: Future<Output = Result<(), waymesh_provision::Error>>>(
    installation: InstallStatus,
    probe: Result<(), ProbeError>,
    rollback: impl FnOnce() -> F,
) -> Deployment {
    let mut outcome = Deployment::installed();
    let Err(error) = probe else {
        return outcome;
    };
    let inbound = error.inbound();
    let action = match installation {
        InstallStatus::Unchanged => {
            format!("Existing installation retained. Check inbound {inbound}.")
        }
        InstallStatus::Created => {
            outcome.status = DeploymentStatus::Rollback;
            match rollback().await {
                Ok(()) => {
                    format!("New installation removed. Check inbound {inbound} before retrying.")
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
#[serde(remote = "Self", deny_unknown_fields)]
struct Remove {
    id: Uuid,
    #[serde(default, deserialize_with = "pro::optional")]
    expected_generation: Option<u32>,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    emergency_entry_id: Option<Uuid>,
    #[serde(default, deserialize_with = "pro::optional")]
    emergency_entry_generation: Option<u32>,
}

object_only!(Remove);

// The exclusive VPS lease covers this check, login and deletion. An edit
// keeps the UUID and pin, so neither proves which generation was reviewed.
// Requests from builds predating edits can only name generation one.
fn removal_identity(
    ctl: &Control,
    token: &str,
    input: &Remove,
) -> waymesh_access::Result<Identity> {
    change::ensure_clean(&ctl.db)?;
    let record = store::get(&ctl.db, input.id)?;
    trial::ensure_clean(&ctl.db, record.identity.server)?;
    if input.expected_generation.unwrap_or(1) != record.generation
        || input.fingerprint != record.identity.fingerprint
    {
        return Err(Error::Conflict);
    }
    // Authenticate the stored destination before sending fresh credentials.
    ctl.vault.endpoint(token, &record)?;
    if let Some(peer) = store::removal_peer(&ctl.db, &record.identity, input.emergency_entry_id)? {
        if input.emergency_entry_generation.unwrap_or(1) != peer.generation {
            return Err(Error::Conflict);
        }
        ctl.vault.endpoint(token, &peer)?;
    } else if input.emergency_entry_generation.is_some() {
        return Err(Error::Conflict);
    }
    Ok(record.identity)
}

async fn remove(State(app): State<App>, owner: Bearer, Json(input): Json<Remove>) -> Reply {
    let id = input.id;
    let emergency = input.emergency_entry_id;
    let (guard, target) = app
        .exclusive(owner, move |ctl, token| {
            let identity = removal_identity(ctl, token, &input)?;
            Ok(Target {
                address: (identity.server, identity.ssh_port).into(),
                fingerprint: identity.fingerprint,
                credential: credential(input.password, input.private_key)?,
            })
        })
        .await?;
    app.vps.worker.idle().await?;
    detached(async move {
        let _guard = guard;
        let removal = waymesh_provision::Removal::prepare(&target, id)
            .await
            .map_err(remote)?;
        remove_relay(&app, id, emergency, removal.execute()).await
    })
    .await
}

async fn remove_relay(
    app: &App,
    id: Uuid,
    emergency: Option<Uuid>,
    command: impl Future<Output = Result<(), waymesh_provision::Error>>,
) -> Reply {
    app.complete(move |ctl| store::begin_removal(&mut ctl.db, id, emergency))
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

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Probe {
    id: Uuid,
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
}

object_only!(Probe);

async fn probe(
    State(app): State<App>,
    owner: Bearer,
    Json(Probe { id, pro }): Json<Probe>,
) -> Reply {
    let (_guard, endpoint) = app
        .exclusive(owner, move |ctl, token| {
            if let Some(pro) = pro {
                pro.check_probe(ctl, token, id)?;
            }
            Ok(ctl
                .vault
                .client(&ctl.db, token, &store::get(&ctl.db, id)?)?)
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
    Ok(ctl.vault.client(&ctl.db, token, &record)?)
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Connect {
    id: Uuid,
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::ConnectionGuard>,
}

object_only!(Connect);

async fn connect(
    State(app): State<App>,
    owner: Bearer,
    Json(Connect { id, pro }): Json<Connect>,
) -> Reply {
    let (_guard, endpoint) = app
        .exclusive(owner, move |ctl, token| {
            if let Some(pro) = pro {
                pro.check_connection(ctl, token, &[id], None)?;
            }
            ready(ctl, token, id, false)
        })
        .await?;
    launch(&app, vec![id], vec![endpoint], worker::Mode::Priority).await
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Pool {
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::ConnectionGuard>,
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
    waymesh_tunnel::validate_channels(&endpoints).map_err(|_| Error::Invalid)?;
    Ok(endpoints)
}

async fn pool(
    State(app): State<App>,
    owner: Bearer,
    Json(Pool { ids, mode, pro }): Json<Pool>,
) -> Reply {
    let (_guard, (ids, endpoints)) = app
        .exclusive(owner, move |ctl, token| {
            if let Some(pro) = pro {
                pro.check_connection(ctl, token, &ids, Some(mode))?;
            }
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
            waymesh_worker::run_channels(endpoints, mode.into(), shutdown, ready, reports)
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
    let Endpoint::Shadowsocks(endpoint) = endpoint else {
        return Err(Error::Denied.into());
    };
    let mut profile = json!({"format":"waymesh-client/v1","server":endpoint.server,"port":endpoint.port,"key":endpoint.key.expose_secret()});
    if endpoint.method != waymesh_link::Method::Aes256Gcm {
        profile["format"] = json!("waymesh-client/v2");
        profile["method"] = json!(endpoint.method);
    }
    Ok(Json(profile))
}
