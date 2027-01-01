//! Explicit owner operations for a single saved host. No relay is required.
use super::*;
use axum::extract::rejection::JsonRejection;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Zone {
    server: Ipv4Addr,
}
object_only!(Zone);

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Access {
    version: u32,
    host_id: String,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    #[serde(default, deserialize_with = "public_key")]
    public_key: Option<String>,
}
object_only!(Access);

fn public_key<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

pub(super) async fn zone(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Zone>, JsonRejection>,
) -> Reply {
    let Json(input) = input.map_err(|_| Error::Invalid)?;
    app.owner(owner, |_, _| Ok(())).await?;
    check_server(input.server)?;
    let country = app.geo.country(input.server).await;
    let source = country.as_ref().map(|_| "registry");
    Ok(Json(json!({"zone":country,"source":source})))
}

impl Access {
    async fn prepare(
        self,
        app: &App,
        owner: Bearer,
    ) -> Result<(OwnedMutexGuard<()>, Target), Failure> {
        let host = pro::HostGuard {
            version: self.version,
            host_id: self.host_id,
        };
        let result = app
            .exclusive(owner, move |ctl, token| {
                host.check_host(ctl, token, self.server, self.ssh_port, &self.fingerprint)?;
                ssh_target(
                    self.server,
                    self.ssh_port,
                    self.fingerprint,
                    self.password,
                    self.private_key,
                )
            })
            .await?;
        app.vps.worker.idle().await?;
        Ok(result)
    }
}

pub(super) async fn access(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Access>, JsonRejection>,
) -> Reply {
    // Sanitize JSON failures too. A malformed field may itself contain a secret.
    let Json(input) = input.map_err(|_| Error::Invalid)?;
    if input.public_key.is_some() {
        return Err(Error::Invalid.into());
    }
    let (_guard, target) = input.prepare(&app, owner).await?;
    waymesh_provision::check_access(&target)
        .await
        .map_err(remote)?;
    ok()
}

pub(super) async fn key(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Access>, JsonRejection>,
) -> Reply {
    let Json(mut input) = input.map_err(|_| Error::Invalid)?;
    let public = SecretString::from(input.public_key.take().ok_or(Error::Invalid)?);
    let (guard, target) = input.prepare(&app, owner).await?;
    detached(async move {
        let _guard = guard;
        let result = waymesh_provision::add_owner_key(&target, public.expose_secret())
            .await
            .map_err(|error| match error {
                waymesh_provision::Error::PublicKey => Failure::new(StatusCode::BAD_REQUEST, error),
                _ => remote(error),
            })?;
        let status = match result {
            InstallStatus::Created => "added",
            InstallStatus::Unchanged => "unchanged",
        };
        Ok(Json(json!({"ok":true,"status":status})))
    })
    .await
}
