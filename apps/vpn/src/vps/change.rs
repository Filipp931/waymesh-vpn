//! A single durable change outlives the HTTP request and the owner session.
use super::*;
use axum::extract::rejection::JsonRejection;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use waymesh_access::Result as DbResult;
use waymesh_provision::change::{Change, Outcome};

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Input {
    id: Uuid,
    expected_generation: u32,
    new_port: u16,
    method: Method,
    rotate_key: bool,
    #[serde(default, deserialize_with = "bearer")]
    vless_uuid: Option<Uuid>,
    #[serde(default, deserialize_with = "bearer")]
    credential_uuid: Option<Uuid>,
    acknowledge_profiles: bool,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
}
object_only!(Input);

fn bearer<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Uuid>, D::Error> {
    let value = SecretString::from(String::deserialize(input)?);
    let text = value.expose_secret();
    Uuid::try_parse(text)
        .ok()
        .filter(|id| {
            text.len() == 36
                && id.get_variant() == uuid::Variant::RFC4122
                && id.get_version() == Some(uuid::Version::Random)
        })
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("expected a random UUIDv4"))
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Recovery {
    id: Uuid,
    change_id: Uuid,
    expected_generation: u32,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
}
object_only!(Recovery);

// This exact byte string is the AEAD associated data for the staged key.
// In particular, even a same-port, same-method rotation cannot be replayed
// against another generation or swapped with the current installation key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    change_id: Uuid,
    generation: u32,
    previous_seal: [u8; 32],
    next: Identity,
    rotate_key: bool,
    pro: Option<pro::Edit>,
}

struct Journal {
    intent: Vec<u8>,
    candidate: Vec<u8>,
}

impl Journal {
    fn read(db: &Connection) -> DbResult<Option<Self>> {
        Ok(db
            .query_row(
                "SELECT intent,candidate FROM vps_change WHERE id=1",
                [],
                |row| {
                    Ok(Self {
                        intent: row.get(0)?,
                        candidate: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    fn decode(&self) -> DbResult<Intent> {
        serde_json::from_slice(&self.intent).map_err(|_| Error::Storage)
    }

    fn insert(&self, db: &mut Connection) -> DbResult<()> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_clean(&tx)?;
        tx.execute(
            "INSERT INTO vps_change(id,intent,candidate) VALUES(1,?1,?2)",
            params![self.intent, self.candidate],
        )?;
        store::commit(tx)
    }
}

pub(super) fn pending(db: &Connection) -> DbResult<Option<(Uuid, Value)>> {
    let Some(journal) = Journal::read(db)? else {
        return Ok(None);
    };
    let intent = journal.decode()?;
    Ok(Some((
        intent.next.id,
        json!({
            "change_id":intent.change_id, "new_port":intent.next.port,
            "method":intent.next.method, "rotate_key":intent.rotate_key
        }),
    )))
}

pub(super) fn ensure_clean(db: &Connection) -> waymesh_access::Result<()> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM vps_change)", [], |r| {
        r.get::<_, bool>(0)
    })? {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn conflict(message: &str) -> Failure {
    Failure::new(StatusCode::CONFLICT, message)
}

fn original(ctl: &Control, id: Uuid, generation: u32, pin: &str) -> Result<store::Record, Failure> {
    let record = store::get(&ctl.db, id)?;
    if matches!(record.identity.role, Role::Exit { .. }) {
        return Err(conflict(
            "An exit cannot be changed independently. Replace the entry and exit as a pair.",
        ));
    }
    if record.generation != generation || generation == u32::MAX {
        return Err(conflict(
            "This installation has changed. Refresh its settings before continuing.",
        ));
    }
    if record.identity.fingerprint != pin {
        return Err(conflict(
            "The SSH fingerprint differs from the saved installation.",
        ));
    }
    if record.relay_matches != Some(true) {
        return Err(conflict(
            "The installed relay version is unknown or differs from this build. Use the original build or replace the installation.",
        ));
    }
    if !record.changeable() {
        return Err(conflict(
            "Resolve any unfinished installation or removal before changing this channel.",
        ));
    }
    trial::ensure_clean(&ctl.db, record.identity.server)?;
    Ok(record)
}

// Never reacquire the owner session after remote mutation. Prepare both
// configs and the final installation seal while the owner is authenticated.
struct Operation {
    target: Target,
    intent: Intent,
    journal: Journal,
    previous: Endpoint,
    replacement: Endpoint,
    previous_config: SecretString,
    replacement_config: SecretString,
    descriptor: Vec<u8>,
    sealed: Vec<u8>,
}

impl Operation {
    fn prepare(ctl: &mut Control, token: &str, input: Input) -> Result<Self, Failure> {
        ensure_clean(&ctl.db)?;
        let record = original(ctl, input.id, input.expected_generation, &input.fingerprint)?;
        let old = &record.identity;
        if old.device && !input.acknowledge_profiles {
            return Err(conflict(
                "Confirm that all existing device profiles must be replaced.",
            ));
        }
        let uuid = match (input.vless_uuid, input.credential_uuid) {
            (None, uuid) => uuid,
            (Some(uuid), None) if input.method == Method::Engine(Protocol::Vless) => Some(uuid),
            _ => return Err(Error::Invalid.into()),
        };
        if input.new_port < 1024
            || input.new_port == old.ssh_port
            || !input.method.supports(old.role, old.device)
            || uuid.is_some() && (!input.rotate_key || !input.method.custom_uuid())
        {
            return Err(Error::Invalid.into());
        }
        if !input.rotate_key && (old.method != input.method || old.port == input.new_port) {
            return Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "Change the port or rotate the key. Switching methods requires a new key.",
            ));
        }
        let target = ssh_target(
            old.server,
            old.ssh_port,
            input.fingerprint,
            input.password,
            input.private_key,
        )?;
        let saved = ctl
            .vault
            .host(&ctl.db, token, old.server, old.ssh_port, &old.fingerprint)?;
        if saved
            .values()
            .any(|port| port.identity.ssh_port == input.new_port)
            || (old.port != input.new_port && saved.contains_key(&input.new_port))
            || plans::list(&ctl.db)?.iter().any(|d| {
                d.claims(old.server, old.port)
                    || d.claims(old.server, input.new_port)
                    || d.uses_ssh(old.server, input.new_port)
                    || matches!(old.role, Role::Entry{exit_id} if d.claims_exit(exit_id))
            })
        {
            return Err(conflict(
                "A saved installation, SSH port or unfinished setup reserves this channel or port.",
            ));
        }
        let next = Identity {
            port: input.new_port,
            method: input.method,
            ..old.clone()
        };
        let pro = pro::Edit::prepare(ctl, token, input.pro, old, &next).map_err(|error| {
            if matches!(error, Error::Conflict) {
                conflict("Check the saved Pro board. Edit a managed channel from its current reviewed plan.")
            } else {
                error.into()
            }
        })?;
        let replacement = if input.rotate_key {
            if let Some(uuid) = uuid
                && let Endpoint::Vless(current) = ctl.vault.endpoint(token, &record)?.client()
                && uuid == current.uuid
            {
                return Err(Error::Invalid.into());
            }
            Relay::generate(&next, uuid)?
        } else {
            ctl.vault.endpoint(token, &record)?.move_port(next.port)
        };
        let intent = Intent {
            change_id: Uuid::new_v4(),
            generation: record.generation,
            previous_seal: Sha256::digest(&record.sealed).into(),
            next,
            rotate_key: input.rotate_key,
            pro,
        };
        let bytes = serde_json::to_vec(&intent).map_err(|_| Error::Storage)?;
        let journal = Journal {
            candidate: ctl.vault.seal_endpoint(token, &bytes, &replacement)?,
            intent: bytes,
        };
        let operation = Self::load(ctl, token, target, record, journal)?;
        operation.journal.insert(&mut ctl.db)?;
        Ok(operation)
    }

    fn resume(ctl: &Control, token: &str, recovery: Recovery) -> Result<Self, Failure> {
        let record = original(
            ctl,
            recovery.id,
            recovery.expected_generation,
            &recovery.fingerprint,
        )?;
        let journal = Journal::read(&ctl.db)?.ok_or(Error::Conflict)?;
        if journal.decode()?.change_id != recovery.change_id {
            return Err(Error::Conflict.into());
        }
        let target = ssh_target(
            record.identity.server,
            record.identity.ssh_port,
            recovery.fingerprint,
            recovery.password,
            recovery.private_key,
        )?;
        Ok(Self::load(ctl, token, target, record, journal)?)
    }

    fn load(
        ctl: &Control,
        token: &str,
        target: Target,
        record: store::Record,
        journal: Journal,
    ) -> DbResult<Self> {
        let intent = journal.decode()?;
        let next = &intent.next;
        if intent.generation != record.generation
            || intent.previous_seal != <[u8; 32]>::from(Sha256::digest(&record.sealed))
            || *next
                != (Identity {
                    port: next.port,
                    method: next.method,
                    ..record.identity.clone()
                })
        {
            return Err(Error::Conflict);
        }
        let vault = &ctl.vault;
        let previous = vault.endpoint(token, &record)?;
        let replacement = vault.open_endpoint(token, next, &journal.intent, &journal.candidate)?;
        let upstream = vault.upstream(&ctl.db, token, next, true)?;
        let upstream = upstream.as_ref().map(|(_, relay)| relay);
        let (descriptor, sealed) = vault.seal(token, next, &replacement)?;
        Ok(Self {
            previous_config: previous.config(record.identity.role, upstream)?,
            replacement_config: replacement.config(next.role, upstream)?,
            previous: previous.client(),
            replacement: replacement.client(),
            target,
            intent,
            journal,
            descriptor,
            sealed,
        })
    }

    async fn execute(&self, recovery: bool) -> Result<Resolution, Failure> {
        let change = Change {
            installation_id: self.intent.next.id,
            change_id: self.intent.change_id,
            previous: &self.previous_config,
            replacement: &self.replacement_config,
            binary: RELAY,
        };
        let mut verified = None;
        let result = if recovery {
            change.reconcile(&self.target).await
        } else {
            change
                .run(&self.target, || async {
                    let check = measure(&self.replacement).await;
                    let ok = check.0.is_ok();
                    verified = Some(check);
                    ok
                })
                .await
        };
        let outcome = result.map_err(|reason| {
            remote(format!(
                "Change unconfirmed. Reconcile this installation with a fresh SSH login. {reason}"
            ))
        })?;
        Ok(self.check(outcome, verified, measure).await)
    }

    async fn check(
        &self,
        outcome: Outcome,
        verified: Option<Check>,
        mut measure: impl AsyncFnMut(&Endpoint) -> Check,
    ) -> Resolution {
        use waymesh_provision::Error::{Service, Transfer};
        let check = match outcome {
            // A reconcile has only checked the files and local listeners.
            Outcome::Committed => Some(match verified {
                Some(result) => result,
                None => measure(&self.replacement).await,
            }),
            // Startup can fail before the candidate probe was requested.
            Outcome::Reverted | Outcome::Unchanged(Service | Transfer) => {
                Some(measure(&self.previous).await)
            }
            Outcome::Unchanged(_) => None,
        };
        Resolution { outcome, check }
    }

    fn finish(self, db: &mut Connection, result: Resolution) -> DbResult<Value> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let next = &self.intent.next;
        let id = next.id.to_string();
        let current = store::get(&tx, next.id)?;
        if !current.changeable()
            || self.intent.previous_seal != <[u8; 32]>::from(Sha256::digest(&current.sealed))
            || tx.execute(
                "DELETE FROM vps_change WHERE id=1 AND intent=?1 AND candidate=?2",
                params![self.journal.intent, self.journal.candidate],
            )? != 1
            || tx.execute(
                "UPDATE vps SET generation=generation+1 WHERE id=?1 AND generation=?2",
                params![id, self.intent.generation],
            )? != 1
        {
            return Err(Error::Conflict);
        }
        let committed = result.outcome == Outcome::Committed;
        if committed {
            if let Some(edit) = self.intent.pro {
                edit.apply(&tx, next)?;
            }
            tx.execute(
                "UPDATE vps SET port=?2,descriptor=?3,sealed=?4 WHERE id=?1",
                params![id, next.port, self.descriptor, self.sealed],
            )?;
        }
        let verified = result.check.as_ref().is_some_and(|check| check.0.is_ok());
        if let Some((probe, measurement)) = result.check {
            tx.execute(
                "UPDATE vps SET status=?2,error=?3,probe_ms=?4,probed_at=?5 WHERE id=?1",
                params![
                    id,
                    if verified { "ready" } else { "failed" },
                    probe.err().map(|e| e.to_string()),
                    measurement.map(|m| m.ms),
                    measurement.map(|m| m.at)
                ],
            )?;
        } else if let Outcome::Unchanged(waymesh_provision::Error::Conflict) = result.outcome {
            // A service or file mismatch needs a pinned SSH verification.
            // Possession of a working key alone cannot restore readiness.
            tx.execute("UPDATE vps SET status='failed',deployment_error=?2,error=NULL,probe_ms=NULL,probed_at=NULL WHERE id=?1",
                params![id,waymesh_provision::Error::Conflict.to_string()])?;
        }
        store::commit(tx)?;
        Ok(
            json!({"id":id,"outcome":if committed {"committed"} else {"reverted"},
            "generation":self.intent.generation+1, "verified":verified,
            "profiles_invalidated":committed && next.device}),
        )
    }
}

type Check = ProbeResult;
struct Resolution {
    outcome: Outcome,
    check: Option<Check>,
}

pub(super) async fn start(
    State(app): State<App>,
    owner: Bearer,
    request: Result<Json<Input>, JsonRejection>,
) -> Reply {
    let Json(input) = request.map_err(|_| Error::Invalid)?;
    execute(app, owner, false, move |ctl, token| {
        Operation::prepare(ctl, token, input)
    })
    .await
}

pub(super) async fn reconcile(
    State(app): State<App>,
    owner: Bearer,
    request: Result<Json<Recovery>, JsonRejection>,
) -> Reply {
    let Json(input) = request.map_err(|_| Error::Invalid)?;
    execute(app, owner, true, move |ctl, token| {
        Operation::resume(ctl, token, input)
    })
    .await
}

async fn execute(
    app: App,
    owner: Bearer,
    recovery: bool,
    prepare: impl FnOnce(&mut Control, &str) -> Result<Operation, Failure> + Send + 'static,
) -> Reply {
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
    detached(async move {
        let _guard = guard;
        let Json(operation) = app
            .run(move |ctl, now| {
                ctl.access.list_groups(token.expose_secret(), now)?;
                prepare(ctl, token.expose_secret())
            })
            .await?;
        let result = operation.execute(recovery).await?;
        let failure = match &result.outcome {
            Outcome::Unchanged(reason) => Some(remote(reason)),
            _ => None,
        };
        let response = app
            .complete(move |ctl| operation.finish(&mut ctl.db, result))
            .await?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(Json(response))
    })
    .await
}
