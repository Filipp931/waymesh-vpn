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
use waymesh_link::Endpoint;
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
}

#[derive(Serialize)]
pub(super) struct Record {
    #[serde(flatten)]
    pub identity: Identity,
    pub status: String,
    pub error: Option<String>,
    #[serde(skip)]
    sealed: Vec<u8>,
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
    Ok(Record {
        identity,
        status: row.get(1)?,
        error: row.get(2)?,
        sealed: row.get(3)?,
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

pub(super) fn list(db: &Connection) -> Result<Vec<Record>> {
    let mut statement =
        db.prepare("SELECT descriptor,status,error,sealed,id,server,port FROM vps ORDER BY rowid")?;
    Ok(statement
        .query_map([], row)?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn get(db: &Connection, id: Uuid) -> Result<Record> {
    db.query_row(
        "SELECT descriptor,status,error,sealed,id,server,port FROM vps WHERE id=?1",
        [id.to_string()],
        row,
    )
    .optional()?
    .ok_or(Error::NotFound)
}

pub(super) fn finish(db: &mut Connection, id: Uuid, error: Option<String>) -> Result<()> {
    let status = if error.is_none() { "ready" } else { "failed" };
    write(db, |tx| {
        tx.execute(
            "UPDATE vps SET status=?2,error=?3 WHERE id=?1",
            params![id.to_string(), status, error],
        )
    })
}

pub(super) fn forget(db: &mut Connection, id: Uuid) -> Result<()> {
    write(db, |tx| {
        tx.execute("DELETE FROM vps WHERE id=?1", [id.to_string()])
    })
}

impl Vault {
    pub fn open(db: &Connection) -> Result<Self> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vps(
            id TEXT PRIMARY KEY, server TEXT NOT NULL, port INTEGER NOT NULL,
            descriptor BLOB NOT NULL, sealed BLOB NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','ready','failed')),
            error TEXT, UNIQUE(server,port)
        ) STRICT;",
        )?;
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
        Endpoint::new(identity.server, identity.port, key.into()).map_err(|_| Error::Crypto)
    }

    pub(super) fn prepare(
        &self,
        db: &mut Connection,
        token: &str,
        mut identity: Identity,
    ) -> Result<(Uuid, Endpoint)> {
        let existing = db
            .query_row(
                "SELECT descriptor,status,error,sealed,id,server,port FROM vps
                 WHERE server=?1 AND port=?2",
                params![identity.server.to_string(), identity.port],
                row,
            )
            .optional()?;
        if let Some(record) = existing {
            identity.id = record.identity.id;
            if identity != record.identity {
                return Err(Error::Conflict);
            }
            let endpoint = self.endpoint(token, &record)?;
            write(db, |tx| {
                tx.execute(
                    "UPDATE vps SET status='pending',error=NULL WHERE id=?1",
                    [identity.id.to_string()],
                )
            })?;
            return Ok((identity.id, endpoint));
        }
        let endpoint =
            Endpoint::generate(identity.server, identity.port).map_err(|_| Error::Crypto)?;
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
