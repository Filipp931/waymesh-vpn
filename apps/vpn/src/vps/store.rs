//! Only the authenticated ciphertext and the public descriptor enter SQLite.
//! A login unlocks relay operations for that session until logout or restart.
use std::{collections::HashMap, net::Ipv4Addr};

use super::{Endpoint, Method, Relay};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand_core::{OsRng, RngCore};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use waymesh_access::{Error, Result, Session};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
pub struct Vault {
    sessions: HashMap<[u8; 32], (i64, Key)>,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Role {
    #[default]
    Direct,
    Entry {
        exit_id: Uuid,
    },
    Exit {
        source: Ipv4Addr,
        entry_id: Option<Uuid>,
    },
}

impl Role {
    fn is_direct(&self) -> bool {
        *self == Self::Direct
    }

    pub fn source(self) -> Option<Ipv4Addr> {
        match self {
            Self::Exit { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(super) struct Prepared {
    pub endpoint: Endpoint,
    pub config: SecretString,
    pub exit: bool,
    pub verify_only: bool,
}

pub(super) struct SavedPort {
    pub identity: Identity,
    pub verify_only: bool,
    pub removal_pending: bool,
}

pub(super) type Saved = HashMap<u16, SavedPort>;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub id: Uuid,
    pub server: Ipv4Addr,
    pub ssh_port: u16,
    pub port: u16,
    pub fingerprint: String,
    pub device: bool,
    // The original AES-256 descriptors are also the exact AEAD associated
    // data. Changing even their field order would lock existing owners out.
    #[serde(default = "legacy_method", skip_serializing_if = "is_legacy")]
    pub method: Method,
    #[serde(default, skip_serializing_if = "Role::is_direct")]
    pub role: Role,
}

fn legacy_method() -> Method {
    Method::Shadowsocks(waymesh_link::Method::Aes256Gcm)
}

fn is_legacy(method: &Method) -> bool {
    *method == legacy_method()
}

#[derive(Clone, Copy)]
pub(super) struct Measurement {
    pub ms: u32,
    pub at: i64,
}

pub(super) struct Record {
    pub identity: Identity,
    pub generation: u32,
    pub status: String,
    pub error: Option<String>,
    pub confirmed: bool,
    pub(super) installed: bool,
    // Older databases have no digest. They can verify an existing service
    // but must never upload a replacement on a guessed binary version.
    pub(super) relay_matches: Option<bool>,
    removal_pending: bool,
    pub probe_ms: Option<u32>,
    pub probed_at: Option<i64>,
    pub(super) sealed: Vec<u8>,
}

impl Record {
    pub fn changeable(&self) -> bool {
        self.installed
            && self.confirmed
            && self.relay_matches == Some(true)
            && !matches!(self.identity.role, Role::Exit { .. })
    }

    fn matches(&self, entry: &Identity, saved: bool) -> bool {
        self.confirmed
            && self.status == "ready"
            && !self.identity.device
            && self.identity.id != entry.id
            && self.identity.server != entry.server
            && entry.role
                == (Role::Entry {
                    exit_id: self.identity.id,
                })
            && self.identity.role
                == (Role::Exit {
                    source: entry.server,
                    entry_id: saved.then_some(entry.id),
                })
    }

    pub fn public(&self) -> serde_json::Value {
        let mut data = serde_json::json!(&self.identity);
        match self.identity.role {
            Role::Direct => data["role"] = "direct".into(),
            Role::Entry { exit_id } => {
                data["role"] = "entry".into();
                data["exit_id"] = serde_json::json!(exit_id);
            }
            Role::Exit { source, entry_id } => {
                data["role"] = "exit".into();
                data["source"] = serde_json::json!(source);
                if let Some(id) = entry_id {
                    data["entry_id"] = serde_json::json!(id);
                }
            }
        }
        data["method"] = serde_json::json!(self.identity.method);
        data["generation"] = self.generation.into();
        data["changeable"] = self.changeable().into();
        data["change_pending"] = serde_json::Value::Null;
        data["pro_managed"] = false.into();
        data["status"] = serde_json::json!(self.status);
        data["error"] = serde_json::json!(self.error);
        data["installed"] = serde_json::json!(self.installed);
        if self.relay_matches == Some(false) {
            data["relay_changed"] = true.into();
        }
        data["removal_pending"] = serde_json::json!(self.removal_pending);
        data["probe_ms"] = serde_json::json!(self.probe_ms);
        data["probed_at"] = serde_json::json!(self.probed_at);
        data
    }
}

fn associated(identity: &Identity) -> Result<Vec<u8>> {
    serde_json::to_vec(identity).map_err(|_| Error::Storage)
}

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    let identity: Identity = serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    if identity.id.to_string() != row.get::<_, String>(4)?
        || identity.server.to_string() != row.get::<_, String>(5)?
        || identity.port != row.get::<_, u16>(6)?
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let status: String = row.get(1)?;
    let error: Option<String> = row.get(2)?;
    let deployment_error: Option<String> = row.get(9)?;
    let confirmed = status != "pending" && deployment_error.is_none();
    let removal_pending = deployment_error.as_deref() == Some(REMOVAL_WARNING);
    let error = match (deployment_error, error) {
        (Some(previous), Some(latest)) if previous != latest => {
            Some(format!("{previous} Last attempt: {latest}"))
        }
        (Some(previous), _) => Some(previous),
        (_, latest) => latest,
    };
    Ok(Record {
        identity,
        generation: row.get(12)?,
        status,
        error,
        confirmed,
        installed: row.get(10)?,
        relay_matches: row
            .get::<_, Option<Vec<u8>>>(11)?
            .map(|digest| digest == *super::RELAY_DIGEST),
        removal_pending,
        sealed: row.get(3)?,
        probe_ms: row.get(7)?,
        probed_at: row.get(8)?,
    })
}

fn write(
    db: &mut Connection,
    f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<usize>,
) -> Result<()> {
    let tx = db.transaction()?;
    if f(&tx)? != 1 {
        return Err(Error::Conflict);
    }
    commit(tx)
}

pub(super) fn commit(tx: Transaction<'_>) -> Result<()> {
    if tx.execute("UPDATE control SET revision=revision+1 WHERE id=1", [])? != 1 {
        return Err(Error::Conflict);
    }
    tx.commit()?;
    Ok(())
}

/// Reserve every installed or pending relay in the offline preview.
pub(crate) fn saved_relay(db: &Connection, ip: Ipv4Addr) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM vps WHERE server=?1)",
        [ip.to_string()],
        |r| r.get(0),
    )?)
}

pub(super) fn list(db: &Connection) -> Result<Vec<serde_json::Value>> {
    let mut statement =
        db.prepare("SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error,installed,relay_digest,generation FROM vps ORDER BY rowid")?;
    let rows = statement
        .query_map([], row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let by_id: HashMap<_, _> = rows.iter().map(|r| (r.identity.id, r)).collect();
    let pending = super::change::pending(db)?;
    let managed = super::pro::managed(db)?;
    Ok(rows.iter().map(|r| {
        let mut data = r.public();
        data["pro_managed"] = managed.contains(&(r.identity.server, r.identity.port)).into();
        if pending.is_some() {
            data["changeable"] = false.into();
        }
        match r.identity.role {
            Role::Exit { entry_id, .. } if r.status == "ready" && r.confirmed => {
                data["status"] = match entry_id {
                    None => "waiting",
                    Some(id) if by_id.contains_key(&id) => "paired",
                    Some(_) => "retired",
                }.into();
            }
            Role::Entry { exit_id } if !by_id.get(&exit_id).is_some_and(|exit| exit.matches(&r.identity, true)) => {
                data["status"] = "blocked".into();
                data["changeable"] = false.into();
                if r.error.is_none() {
                    data["error"] = "Exit unavailable. Entry removal unconfirmed. Remove the entry separately.".into();
                }
            }
            _ => (),
        }
        if let Some((id, change)) = &pending && *id == r.identity.id {
            data["status"] = "pending".into();
            data["change_pending"] = change.clone();
            data["probe_ms"] = serde_json::Value::Null;
            data["probed_at"] = serde_json::Value::Null;
            data["error"] = "Change pending. Reconcile this installation before continuing.".into();
        }
        data
    }).collect())
}

pub(super) fn get(db: &Connection, id: Uuid) -> Result<Record> {
    lookup(db, id)?.ok_or(Error::NotFound)
}

fn lookup(db: &Connection, id: Uuid) -> Result<Option<Record>> {
    Ok(db.query_row(
        "SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error,installed,relay_digest,generation FROM vps WHERE id=?1",
        [id.to_string()],
        row,
    )
    .optional()?)
}

pub(super) fn finish(db: &mut Connection, id: Uuid, outcome: super::Deployment) -> Result<()> {
    use super::DeploymentStatus::{Installed, Rollback};
    if outcome.status != Installed && outcome.error.is_none() {
        return Err(Error::Invalid);
    }
    let status = if outcome.error.is_none() {
        "ready"
    } else {
        "failed"
    };
    // A new rollback replaces an earlier warning. Refused retries retain
    // the last rollback result alongside the most recent attempt.
    write(db, |tx| {
        tx.execute(
            "UPDATE vps SET status=?2,error=?3,probe_ms=?4,probed_at=?5,installed=installed OR ?6,
             deployment_error=CASE WHEN ?6 THEN NULL WHEN ?7 THEN ?3 ELSE coalesce(deployment_error,?3) END
             WHERE id=?1 AND status='pending' AND deployment_error IS NOT ?8",
            params![
                id.to_string(),
                status,
                outcome.error,
                outcome.probe.map(|p| p.ms),
                outcome.probe.map(|p| p.at),
                outcome.status == Installed,
                outcome.status == Rollback,
                REMOVAL_WARNING
            ],
        )
    })
}

// A response proves possession of a relay key, not which service is running
// or whether an interrupted SSH transaction ever completed.
pub(super) fn record_probe(
    db: &mut Connection,
    id: Uuid,
    error: Option<String>,
    probe: Option<Measurement>,
) -> Result<()> {
    let status = if error.is_none() { "ready" } else { "failed" };
    write(db, |tx| {
        tx.execute(
            "UPDATE vps SET probe_ms=?4,probed_at=?5,
             status=CASE WHEN status='pending' OR deployment_error IS NOT NULL THEN status ELSE ?2 END,
             error=CASE WHEN status='pending' OR deployment_error IS NOT NULL THEN error ELSE ?3 END
             WHERE id=?1",
            params![
                id.to_string(),
                status,
                error,
                probe.map(|p| p.ms),
                probe.map(|p| p.at)
            ],
        )
    })
}

pub(super) const REMOVAL_WARNING: &str =
    "Removal unconfirmed. Inspect the VPS, then retry Remove with fresh SSH credentials.";

// Never infer consent to cut off an entry from an ordinary Remove request.
// The caller must name the exact linked entry again, even for an SSH retry.
pub(super) fn removal_peer(
    db: &Connection,
    identity: &Identity,
    emergency: Option<Uuid>,
) -> Result<Option<Record>> {
    let peer = match identity.role {
        Role::Exit {
            entry_id: Some(id), ..
        } => lookup(db, id)?,
        _ => None,
    };
    if peer.as_ref().map(|r| r.identity.id) != emergency
        || peer.as_ref().is_some_and(|r| {
            r.identity.role
                != (Role::Entry {
                    exit_id: identity.id,
                })
        })
    {
        return Err(Error::Conflict);
    }
    Ok(peer)
}

// Persist the uncertainty before the first remote command. Losing a reply,
// the process or the final SQLite commit must leave the key sealed and unusable.
pub(super) fn begin_removal(db: &mut Connection, id: Uuid, emergency: Option<Uuid>) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    super::change::ensure_clean(&tx)?;
    let record = get(&tx, id)?;
    removal_peer(&tx, &record.identity, emergency)?;
    super::plans::revoke(&tx, &record.identity)?;
    // Both a pending B and a missing B fail matches(). A remains separately
    // removable with its original identity, key and removal warning intact.
    if tx.execute(
        "UPDATE vps SET status='pending', deployment_error=?2, error=NULL,
         probe_ms=NULL, probed_at=NULL WHERE id=?1",
        params![id.to_string(), REMOVAL_WARNING],
    )? != 1
    {
        return Err(Error::Conflict);
    }
    commit(tx)
}

pub(super) fn finish_removal(db: &mut Connection, id: Uuid, error: Option<String>) -> Result<()> {
    write(db, |tx| match error {
        Some(message) => tx.execute(
            "UPDATE vps SET status='failed', error=?3
             WHERE id=?1 AND status='pending' AND deployment_error=?2",
            params![id.to_string(), REMOVAL_WARNING, message],
        ),
        None => tx.execute(
            "DELETE FROM vps WHERE id=?1 AND status='pending' AND deployment_error=?2",
            params![id.to_string(), REMOVAL_WARNING],
        ),
    })
}

impl Vault {
    pub fn open(db: &Connection) -> Result<Self> {
        let tx = db.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS vps(
            id TEXT PRIMARY KEY, server TEXT NOT NULL, port INTEGER NOT NULL,
            descriptor BLOB NOT NULL, sealed BLOB NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','ready','failed')),
            error TEXT, probe_ms INTEGER, probed_at INTEGER, deployment_error TEXT, UNIQUE(server,port)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS vps_trials(
            id TEXT PRIMARY KEY, server TEXT NOT NULL UNIQUE,
            ssh_port INTEGER NOT NULL, fingerprint TEXT NOT NULL, port INTEGER NOT NULL,
            tcp_only INTEGER CHECK(tcp_only IN (0,1)), protocol TEXT
        ) STRICT;
        CREATE TABLE IF NOT EXISTS vps_change(
            id INTEGER PRIMARY KEY CHECK(id=1), intent BLOB NOT NULL, candidate BLOB NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS vps_plans(
            id TEXT PRIMARY KEY, plan BLOB NOT NULL, relay_digest BLOB NOT NULL
        ) STRICT;",
        )?;
        if !tx.column_exists(None, "vps_trials", "tcp_only")? {
            tx.execute_batch(
                "ALTER TABLE vps_trials ADD COLUMN tcp_only INTEGER CHECK(tcp_only IN (0,1))",
            )?;
        }
        if !tx.column_exists(None, "vps_trials", "protocol")? {
            tx.execute_batch("ALTER TABLE vps_trials ADD COLUMN protocol TEXT")?;
        }
        for column in ["probe_ms", "probed_at"] {
            if !tx.column_exists(None, "vps", column)? {
                tx.execute_batch(&format!("ALTER TABLE vps ADD COLUMN {column} INTEGER"))?;
            }
        }
        if !tx.column_exists(None, "vps", "deployment_error")? {
            // Before this migration one field held both kinds of errors.
            // Only known probe messages and explicitly retained installations
            // can recover without a new SSH confirmation.
            tx.execute_batch(
                "ALTER TABLE vps ADD COLUMN deployment_error TEXT;
                 UPDATE vps SET deployment_error=coalesce(error,'Installation unconfirmed.')
                 WHERE status='failed' AND (error IS NULL OR (
                   error NOT IN ('authenticated TCP probe failed','authenticated UDP probe failed',
                     'relay probe timed out','invalid relay configuration','secure randomness unavailable')
                   AND error NOT LIKE '%. Existing installation retained. Check inbound TCP and UDP.'
                 ));",
            )?;
        }
        if !tx.column_exists(None, "vps", "installed")? {
            // Once verified, a missing service must never silently regain
            // the same bearer key, including after a later failed retry.
            tx.execute_batch(
                "ALTER TABLE vps ADD COLUMN installed INTEGER NOT NULL DEFAULT 0;
                 UPDATE vps SET installed=1 WHERE status='ready'
                    OR (status='failed' AND deployment_error IS NULL);",
            )?;
        }
        if !tx.column_exists(None, "vps", "relay_digest")? {
            tx.execute_batch("ALTER TABLE vps ADD COLUMN relay_digest BLOB")?;
        }
        if !tx.column_exists(None, "vps", "generation")? {
            tx.execute_batch("ALTER TABLE vps ADD COLUMN generation INTEGER NOT NULL DEFAULT 1 CHECK(generation>0)")?;
        }
        tx.commit()?;
        Ok(Self {
            sessions: HashMap::new(),
        })
    }

    pub fn unlock(
        &mut self,
        session: &Session,
        network: Uuid,
        password: &str,
        now: i64,
    ) -> Result<()> {
        let salt = [b"waymesh:vps:v1\0".as_slice(), network.as_bytes()].concat();
        let mut key = Zeroizing::new([0u8; 32]);
        let params = Params::new(65536, 3, 1, None).map_err(|_| Error::Crypto)?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut key[..])
            .map_err(|_| Error::Crypto)?;
        self.sessions.retain(|_, (until, _)| *until > now);
        self.sessions.insert(
            Sha256::digest(session.token.expose_secret().as_bytes()).into(),
            (session.expires_at, key),
        );
        Ok(())
    }

    pub fn lock(&mut self, token: &str) {
        self.sessions
            .remove(&<[u8; 32]>::from(Sha256::digest(token.as_bytes())));
    }

    fn cipher(&self, token: &str) -> Result<XChaCha20Poly1305> {
        let (_, key) = self
            .sessions
            .get(&<[u8; 32]>::from(Sha256::digest(token.as_bytes())))
            .ok_or(Error::Unauthorized)?;
        Ok(XChaCha20Poly1305::new((&**key).into()))
    }

    pub(super) fn endpoint(&self, token: &str, record: &Record) -> Result<Relay> {
        self.open_endpoint(
            token,
            &record.identity,
            &associated(&record.identity)?,
            &record.sealed,
        )
    }

    pub(super) fn open_endpoint(
        &self,
        token: &str,
        identity: &Identity,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Relay> {
        let (nonce, ciphertext) = sealed.split_at_checked(24).ok_or(Error::Storage)?;
        let key = self
            .cipher(token)?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        let key = String::from_utf8(key).map_err(|_| Error::Crypto)?;
        Relay::decode(identity, key.into())
    }

    // A verified pin on a saved SSH socket applies even when adding a port.
    // Authenticate each descriptor before trusting it for a remote request.
    pub(super) fn host(
        &self,
        db: &Connection,
        token: &str,
        server: Ipv4Addr,
        ssh_port: u16,
        fingerprint: &str,
    ) -> Result<Saved> {
        super::trial::ensure_clean(db, server)?;
        super::plans::check_pin(db, server, ssh_port, fingerprint)?;
        let mut statement = db.prepare(
            "SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error,installed,relay_digest,generation
             FROM vps WHERE server=?1"
        )?;
        let mut saved = HashMap::new();
        for r in statement.query_map([server.to_string()], row)? {
            let r = r?;
            self.endpoint(token, &r)?;
            let id = r.identity;
            if id.ssh_port == ssh_port && id.fingerprint != fingerprint {
                return Err(Error::Conflict);
            }
            saved.insert(
                id.port,
                SavedPort {
                    identity: id,
                    verify_only: r.installed || r.relay_matches.is_none(),
                    removal_pending: r.removal_pending,
                },
            );
        }
        Ok(saved)
    }

    // Only the entry key ever leaves the vault for a paired client. Even an
    // old "ready" entry cannot authorize operations during emergency removal.
    pub(super) fn client(&self, db: &Connection, token: &str, record: &Record) -> Result<Endpoint> {
        super::trial::ensure_clean(db, record.identity.server)?;
        super::change::ensure_clean(db)?;
        if record.removal_pending {
            return Err(Error::Conflict);
        }
        if matches!(record.identity.role, Role::Exit { .. }) {
            return Err(Error::Denied);
        }
        self.upstream(db, token, &record.identity, true)?;
        self.endpoint(token, record).map(Relay::client)
    }

    pub(super) fn upstream(
        &self,
        db: &Connection,
        token: &str,
        identity: &Identity,
        saved: bool,
    ) -> Result<Option<(Identity, Relay)>> {
        let Role::Entry { exit_id } = identity.role else {
            return Ok(None);
        };
        let exit = lookup(db, exit_id)?.ok_or(Error::Conflict)?;
        if !exit.matches(identity, saved) {
            return Err(Error::Conflict);
        }
        // A probe, connection or edit on A also uses B. Do not let A
        // bypass an unresolved temporary service on the exit host.
        super::trial::ensure_clean(db, exit.identity.server)?;
        let endpoint = self.endpoint(token, &exit)?;
        Ok(Some((exit.identity, endpoint)))
    }

    fn existing(
        &self,
        db: &Connection,
        token: &str,
        identity: &mut Identity,
    ) -> Result<Option<(Relay, bool)>> {
        if !identity.method.supports(identity.role, identity.device) {
            return Err(Error::Invalid);
        }
        let existing = db
            .query_row(
                "SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error,installed,relay_digest,generation FROM vps
                 WHERE server=?1 AND port=?2",
                params![identity.server.to_string(), identity.port],
                row,
            )
            .optional()?;
        if let Some(record) = existing {
            // A removal may have succeeded remotely. Reinstalling this
            // identity would reactivate every copy of a key being revoked.
            if record.relay_matches == Some(false)
                || record.removal_pending
                || matches!(
                    record.identity.role,
                    Role::Exit {
                        entry_id: Some(_),
                        ..
                    }
                )
            {
                return Err(Error::Conflict);
            }
            identity.id = record.identity.id;
            if *identity != record.identity {
                return Err(Error::Conflict);
            }
            return Ok(Some((
                self.endpoint(token, &record)?,
                record.installed || record.relay_matches.is_none(),
            )));
        }
        Ok(None)
    }

    pub(super) fn port_request(
        &self,
        db: &Connection,
        token: &str,
        identity: &mut Identity,
    ) -> Result<waymesh_provision::PortRequest> {
        let saved = self.existing(db, token, identity)?.is_some();
        self.upstream(db, token, identity, saved)?;
        Ok(waymesh_provision::PortRequest {
            port: identity.port,
            id: saved.then_some(identity.id),
            source: identity.role.source(),
        })
    }

    pub(super) fn seal(
        &self,
        token: &str,
        identity: &Identity,
        endpoint: &Relay,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let descriptor = associated(identity)?;
        let sealed = self.seal_endpoint(token, &descriptor, endpoint)?;
        Ok((descriptor, sealed))
    }

    pub(super) fn seal_endpoint(
        &self,
        token: &str,
        aad: &[u8],
        endpoint: &Relay,
    ) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let secret = endpoint.encode()?;
        let encrypted = self
            .cipher(token)?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret.expose_secret().as_bytes(),
                    aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        Ok([nonce.as_slice(), &encrypted].concat())
    }

    // A pending entry and B's permanent reservation are a single commit.
    // No config is returned to the SSH task before both writes are durable.
    #[cfg(test)]
    pub(super) fn reserve(
        &self,
        db: &mut Connection,
        token: &str,
        identity: Identity,
    ) -> Result<(Uuid, Prepared)> {
        self.reserve_planned(db, token, identity, None)
    }

    pub(super) fn reserve_planned(
        &self,
        db: &mut Connection,
        token: &str,
        mut identity: Identity,
        single_setup: Option<Uuid>,
    ) -> Result<(Uuid, Prepared)> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::trial::ensure_clean(&tx, identity.server)?;
        super::change::ensure_clean(&tx)?;
        if let Some(id) = single_setup {
            super::plans::consume_single(&tx, id, &identity)?;
        }
        let existing = self.existing(&tx, token, &mut identity)?;
        let saved = existing.is_some();
        let (endpoint, verify_only) = match existing {
            Some(saved) => saved,
            None => (Relay::generate(&identity, None)?, false),
        };
        let config = match identity.role {
            Role::Direct => endpoint.config(identity.role, None)?,
            Role::Exit { entry_id: None, .. } if !identity.device => {
                endpoint.config(identity.role, None)?
            }
            Role::Exit { .. } => return Err(Error::Invalid),
            Role::Entry { .. } => {
                let (mut exit, upstream) = self
                    .upstream(&tx, token, &identity, saved)?
                    .ok_or(Error::Conflict)?;
                if !saved {
                    // Reseal B with both IDs in its AAD. Removing A later
                    // never clears this binding or permits a different A.
                    exit.role = Role::Exit {
                        source: identity.server,
                        entry_id: Some(identity.id),
                    };
                    let (descriptor, sealed) = self.seal(token, &exit, &upstream)?;
                    if tx.execute(
                        "UPDATE vps SET descriptor=?2,sealed=?3 WHERE id=?1 AND status='ready' AND deployment_error IS NULL",
                        params![exit.id.to_string(), descriptor, sealed],
                    )? != 1 {
                        return Err(Error::Conflict);
                    }
                }
                endpoint.config(identity.role, Some(&upstream))?
            }
        };
        let rows = if saved {
            tx.execute(
                "UPDATE vps SET status='pending',error=NULL,probe_ms=NULL,probed_at=NULL WHERE id=?1",
                [identity.id.to_string()],
            )?
        } else {
            let (descriptor, sealed) = self.seal(token, &identity, &endpoint)?;
            tx.execute(
                "INSERT INTO vps (id,server,port,descriptor,sealed,status,relay_digest)
                 VALUES (?1,?2,?3,?4,?5,'pending',?6)",
                params![
                    identity.id.to_string(),
                    identity.server.to_string(),
                    identity.port,
                    descriptor,
                    sealed,
                    super::RELAY_DIGEST.as_slice()
                ],
            )?
        };
        if rows != 1 {
            return Err(Error::Conflict);
        }
        commit(tx)?;
        Ok((
            identity.id,
            Prepared {
                endpoint: endpoint.client(),
                config,
                exit: identity.role.source().is_some(),
                verify_only,
            },
        ))
    }
}
