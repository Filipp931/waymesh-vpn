//! Only the authenticated ciphertext and the public descriptor enter SQLite.
//! A login unlocks relay operations for that session until logout or restart.
use std::{collections::HashMap, net::Ipv4Addr};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand_core::{OsRng, RngCore};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use waymesh_access::{Error, Result, Session};
use waymesh_link::{Endpoint, Method};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
pub struct Vault {
    sessions: HashMap<[u8; 32], (i64, Key)>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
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
}

fn legacy_method() -> Method {
    Method::Aes256Gcm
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
    pub status: String,
    pub error: Option<String>,
    pub confirmed: bool,
    removal_pending: bool,
    pub probe_ms: Option<u32>,
    pub probed_at: Option<i64>,
    sealed: Vec<u8>,
}

impl Record {
    pub fn public(&self) -> serde_json::Value {
        let mut data = serde_json::json!(&self.identity);
        data["method"] = serde_json::json!(self.identity.method);
        data["status"] = serde_json::json!(self.status);
        data["error"] = serde_json::json!(self.error);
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
        status,
        error,
        confirmed,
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
    if f(&tx)? != 1 || tx.execute("UPDATE control SET revision=revision+1 WHERE id=1", [])? != 1 {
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
        db.prepare("SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error FROM vps ORDER BY rowid")?;
    Ok(statement
        .query_map([], |r| Ok(row(r)?.public()))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn get(db: &Connection, id: Uuid) -> Result<Record> {
    db.query_row(
        "SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error FROM vps WHERE id=?1",
        [id.to_string()],
        row,
    )
    .optional()?
    .ok_or(Error::NotFound)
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
            "UPDATE vps SET status=?2,error=?3,probe_ms=?4,probed_at=?5,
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

// Persist the uncertainty before the first remote command. Losing a reply,
// the process or the final SQLite commit must leave the key sealed and unusable.
pub(super) fn begin_removal(db: &mut Connection, id: Uuid) -> Result<()> {
    write(db, |tx| {
        tx.execute(
            "UPDATE vps SET status='pending', deployment_error=?2, error=NULL,
             probe_ms=NULL, probed_at=NULL WHERE id=?1",
            params![id.to_string(), REMOVAL_WARNING],
        )
    })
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
        ) STRICT;",
        )?;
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

    pub(super) fn endpoint(&self, token: &str, record: &Record) -> Result<Endpoint> {
        let (nonce, ciphertext) = record.sealed.split_at_checked(24).ok_or(Error::Storage)?;
        let identity = &record.identity;
        let key = self
            .cipher(token)?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &associated(identity)?,
                },
            )
            .map_err(|_| Error::Crypto)?;
        let key = String::from_utf8(key).map_err(|_| Error::Crypto)?;
        Endpoint::with_method(identity.server, identity.port, key.into(), identity.method)
            .map_err(|_| Error::Crypto)
    }

    // Check *all* requested destinations before any SSH or local mutations.
    pub(super) fn existing(
        &self,
        db: &Connection,
        token: &str,
        identity: &mut Identity,
    ) -> Result<Option<Endpoint>> {
        let existing = db
            .query_row(
                "SELECT descriptor,status,error,sealed,id,server,port,probe_ms,probed_at,deployment_error FROM vps
                 WHERE server=?1 AND port=?2",
                params![identity.server.to_string(), identity.port],
                row,
            )
            .optional()?;
        if let Some(record) = existing {
            // A removal may have succeeded remotely. Reinstalling this
            // identity would reactivate every copy of a key being revoked.
            if record.removal_pending {
                return Err(Error::Conflict);
            }
            identity.id = record.identity.id;
            if *identity != record.identity {
                return Err(Error::Conflict);
            }
            return self.endpoint(token, &record).map(Some);
        }
        Ok(None)
    }

    pub(super) fn prepare(
        &self,
        db: &mut Connection,
        token: &str,
        mut identity: Identity,
    ) -> Result<(Uuid, Endpoint)> {
        if let Some(endpoint) = self.existing(db, token, &mut identity)? {
            write(db, |tx| {
                tx.execute(
                    "UPDATE vps SET status='pending',error=NULL,probe_ms=NULL,probed_at=NULL WHERE id=?1",
                    [identity.id.to_string()],
                )
            })?;
            return Ok((identity.id, endpoint));
        }
        let endpoint =
            Endpoint::generate_with_method(identity.server, identity.port, identity.method)
                .map_err(|_| Error::Crypto)?;
        let descriptor = associated(&identity)?;
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let encrypted = self
            .cipher(token)?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: endpoint.key.expose_secret().as_bytes(),
                    aad: &descriptor,
                },
            )
            .map_err(|_| Error::Crypto)?;
        let sealed = [nonce.as_slice(), &encrypted].concat();
        write(db, |tx| {
            tx.execute(
                "INSERT INTO vps (id,server,port,descriptor,sealed,status)
                 VALUES (?1,?2,?3,?4,?5,'pending')",
                params![
                    identity.id.to_string(),
                    identity.server.to_string(),
                    identity.port,
                    descriptor,
                    sealed
                ],
            )
        })?;
        Ok((identity.id, endpoint))
    }
}
