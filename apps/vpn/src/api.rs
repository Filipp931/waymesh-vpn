use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, State},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use waymesh_access::{
    Claim, Device, DeviceProof, Error, Group, GroupRights, InvitePreview, Person, Profile,
};
use waymesh_policy::Request;
use zeroize::Zeroizing;

use crate::{
    control::Archive,
    http::App,
    routes::{self, Preview, Routing},
};

pub fn guest() -> Router<App> {
    Router::new()
        .route("/preview", post(preview))
        .route("/claim", post(claim))
        .route("/profile", post(profile))
}

pub fn owner() -> Router<App> {
    Router::new()
        .merge(crate::geo::router())
        .merge(crate::vps::pro::router())
        .merge(crate::vps::router())
        .route("/login", post(login).layer(DefaultBodyLimit::max(8 * 1024)))
        .route("/logout", post(logout))
        .route("/state", get(state))
        .route("/groups", post(create_group))
        .route("/groups/update", post(change_group))
        .route("/people", post(create_person))
        .route("/people/move", post(move_person))
        .route("/invites", post(invite))
        .route("/invites/cancel", post(cancel))
        .route("/devices/{action}", post(decide))
        .route("/backup", post(backup))
        .route("/policy", post(save))
        .route("/simulate", post(simulate))
}

type Reply<T> = Result<Json<T>, Failure>;

pub struct Failure(StatusCode, String);

impl Failure {
    pub fn new(code: StatusCode, error: impl ToString) -> Self {
        Self(code, error.to_string())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let status = match error {
            Error::Invalid | Error::WeakPassword => StatusCode::BAD_REQUEST,
            Error::Unauthorized | Error::InvalidProof => StatusCode::UNAUTHORIZED,
            Error::Denied | Error::Pending => StatusCode::FORBIDDEN,
            Error::InvalidInvite => StatusCode::GONE,
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::Conflict | Error::AlreadyInitialized | Error::Replay => StatusCode::CONFLICT,
            Error::Throttled => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, error)
    }
}

// Extract only the credential here. The access store verifies it at operation
// time, after any queueing, including for policy-only reads and writes.
pub(crate) struct Bearer(SecretString);

impl Bearer {
    pub(crate) fn token(&self) -> &str {
        self.0.expose_secret()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Bearer {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        let mut headers = parts.headers.get_all(header::AUTHORIZATION).iter();
        let token = headers
            .next()
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .filter(|_| headers.next().is_none())
            .ok_or(Error::Unauthorized)?;
        Ok(Self(token.to_owned().into()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    password: String,
}

async fn login(State(app): State<App>, Json(input): Json<Login>) -> Reply<Value> {
    let password = Zeroizing::new(input.password);
    let permit = app
        .login
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Throttled)?;
    app.run(move |ctl, now| {
        let _permit = permit;
        let session = ctl.access.login(&password, now)?;
        ctl.vault
            .unlock(&session, ctl.access.network_id()?, &password, now)?;
        Ok(json!({ "token": session.token.expose_secret(), "expires_at": session.expires_at }))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Empty {}

async fn logout(State(app): State<App>, owner: Bearer, _: Json<Empty>) -> Reply<Value> {
    app.run(move |ctl, now| {
        ctl.access.logout(owner.token(), now)?;
        ctl.vault.lock(owner.token());
        Ok(json!({ "ok": true }))
    })
    .await
}

#[derive(Serialize)]
struct Snapshot {
    groups: Vec<Group>,
    people: Vec<Person>,
    devices: Vec<Device>,
    control_revision: u64,
    network_id: Uuid,
    public_origin: Option<String>,
    #[serde(flatten)]
    routing: Routing,
}

async fn state(State(app): State<App>, owner: Bearer) -> Reply<Snapshot> {
    let public_origin = app.public_origin.clone();
    app.run(move |ctl, now| {
        Ok(Snapshot {
            groups: ctl.access.list_groups(owner.token(), now)?,
            people: ctl.access.list_people(owner.token(), now)?,
            devices: ctl.access.list_devices(owner.token(), now)?,
            control_revision: ctl.access.control_revision()?,
            network_id: ctl.access.network_id()?,
            public_origin,
            routing: Routing::read(&ctl.db)?,
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGroup {
    name: String,
    policy_group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupChange {
    group_id: Uuid,
    expected_version: u64,
    policy_group: String,
}

fn rights(
    ctl: &mut crate::control::Control,
    owner: &Bearer,
    id: String,
    now: i64,
) -> Result<GroupRights, Failure> {
    ctl.access.list_groups(owner.token(), now)?;
    if !Routing::read(&ctl.db)?.contains(&id) {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            "unknown policy group",
        ));
    }
    Ok(GroupRights { policy_group: id })
}

async fn create_group(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<NewGroup>,
) -> Reply<Group> {
    app.run(move |ctl, now| {
        let rights = rights(ctl, &owner, input.policy_group, now)?;
        Ok(ctl
            .access
            .create_group(owner.token(), &input.name, &rights, now)?)
    })
    .await
}

async fn change_group(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<GroupChange>,
) -> Reply<Group> {
    app.run(move |ctl, now| {
        let rights = rights(ctl, &owner, input.policy_group, now)?;
        Ok(ctl.access.update_group(
            owner.token(),
            input.group_id,
            input.expected_version,
            &rights,
            now,
        )?)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPerson {
    name: String,
    group_id: Uuid,
}

async fn create_person(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<NewPerson>,
) -> Reply<Person> {
    app.run(move |ctl, now| {
        Ok(ctl
            .access
            .create_person(owner.token(), &input.name, input.group_id, now)?)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    person_id: Uuid,
    expected_version: u64,
    group_id: Uuid,
}

async fn move_person(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Move>,
) -> Reply<Person> {
    app.run(move |ctl, now| {
        Ok(ctl.access.move_person(
            owner.token(),
            input.person_id,
            input.expected_version,
            input.group_id,
            now,
        )?)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    person_id: Uuid,
    ttl_secs: i64,
}

async fn invite(State(app): State<App>, owner: Bearer, Json(input): Json<Issue>) -> Reply<Value> {
    app.run(move |ctl, now| {
        let invite = ctl.access.issue_invite(owner.token(), input.person_id, input.ttl_secs, now)?;
        Ok(json!({ "id": invite.id, "token": invite.token.expose_secret(), "expires_at": invite.expires_at }))
    }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    invite_id: Uuid,
}

async fn cancel(State(app): State<App>, owner: Bearer, Json(input): Json<Cancel>) -> Reply<Value> {
    app.run(move |ctl, now| {
        ctl.access
            .cancel_invite(owner.token(), input.invite_id, now)?;
        Ok(json!({ "ok": true }))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

async fn preview(State(app): State<App>, Json(input): Json<Token>) -> Reply<InvitePreview> {
    let token = Zeroizing::new(input.token);
    app.run(move |ctl, now| Ok(ctl.access.preview_invite(&token, now)?))
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    token: String,
    claim: Claim,
}

async fn claim(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(input): Json<Enrollment>,
) -> Reply<Device> {
    let token = Zeroizing::new(input.token);
    app.run(move |ctl, now| Ok(ctl.access.claim(&token, &input.claim, peer.ip(), now)?))
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceId {
    device_id: Uuid,
}

async fn decide(
    State(app): State<App>,
    owner: Bearer,
    Path(action): Path<String>,
    Json(input): Json<DeviceId>,
) -> Reply<Device> {
    app.run(move |ctl, now| {
        let token = owner.token();
        Ok(match action.as_str() {
            "approve" => ctl.access.approve(token, input.device_id, now)?,
            "reject" => ctl.access.reject(token, input.device_id, now)?,
            "revoke" => ctl.access.revoke(token, input.device_id, now)?,
            _ => return Err(Error::NotFound.into()),
        })
    })
    .await
}

#[derive(Serialize)]
struct Grant {
    #[serde(flatten)]
    profile: Profile,
    policy_revision: u32,
}

async fn profile(State(app): State<App>, Json(proof): Json<DeviceProof>) -> Reply<Grant> {
    app.run(move |ctl, now| {
        if now < ctl.profile_after {
            return Err(Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "proof window draining after restore",
            ));
        }
        let profile = ctl.access.profile(&proof, now)?;
        let routing = Routing::read(&ctl.db)?;
        if !routing.contains(&profile.policy_group) {
            return Err(Error::Denied.into());
        }
        Ok(Grant {
            profile,
            policy_revision: routing.policy.revision,
        })
    })
    .await
}

async fn save(State(app): State<App>, owner: Bearer, Json(input): Json<Routing>) -> Reply<Routing> {
    app.run(move |ctl, now| {
        let groups = ctl.access.list_groups(owner.token(), now)?;
        input
            .validate()
            .map_err(|e| Failure::new(StatusCode::BAD_REQUEST, e))?;
        if groups
            .iter()
            .any(|g| !input.contains(&g.rights.policy_group))
        {
            return Err(Failure::new(
                StatusCode::CONFLICT,
                "a policy group is still in use",
            ));
        }
        Ok(input.save(&mut ctl.db)?)
    })
    .await
}

async fn simulate(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Request>,
) -> Reply<Preview> {
    app.run(move |ctl, now| {
        ctl.access.list_groups(owner.token(), now)?;
        Routing::validate_samples(&input.policy, &input.health)
            .map_err(|e| Failure::new(StatusCode::BAD_REQUEST, e))?;
        Ok(routes::simulate(input))
    })
    .await
}

async fn backup(State(app): State<App>, owner: Bearer, _: Json<Empty>) -> Reply<Archive> {
    app.run(move |ctl, now| Ok(ctl.backup(owner.token(), now)?))
        .await
}
