#![doc = include_str!("../OWNER.md")]

use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::Duration,
};

use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Configuration, Error,
    signed::{MAX_CIPHERTEXT_BYTES, MAX_RECORD_BYTES, SignedSnapshot},
};

/// Both coordinates are required. Obtain these from the trusted owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub version: u64,
    pub hash: [u8; 32],
}

impl Head {
    pub const GENESIS: Self = Self {
        version: 0,
        hash: [0; 32],
    };

    pub fn of(record: &SignedSnapshot) -> Self {
        Self {
            version: record.expected_version() + 1,
            hash: record.record_hash(),
        }
    }

    fn from_latest(record: Option<&SignedSnapshot>) -> Self {
        record.map_or(Self::GENESIS, Self::of)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OwnerError {
    #[error(transparent)]
    Record(#[from] Error),
    #[error("owner store unavailable, locked or invalid")]
    Store,
    #[error("unfinished publication requires resume")]
    Pending,
}

impl From<rusqlite::Error> for OwnerError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

type Local<T> = Result<T, OwnerError>;

/// One protected checkpoint and one separate encrypted backup per network.
pub struct Owner {
    db: Connection,
    network: Uuid,
    pin: [u8; 32],
}

struct State {
    head: Head,
    latest: Option<SignedSnapshot>,
    pending: Option<Vec<u8>>,
}

fn resolve(path: &Path) -> Local<PathBuf> {
    let name = path.file_name().ok_or(OwnerError::Store)?;
    // file_name() alone would silently drop a trailing directory marker.
    if name == ":memory:"
        || !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes())
    {
        return Err(OwnerError::Store);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent
        .canonicalize()
        .map_err(|_| OwnerError::Store)?
        .join(name))
}

fn file(path: &Path, create: bool) -> Local<()> {
    if create {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).map_err(|_| OwnerError::Store)?;
    }
    if !path.symlink_metadata().is_ok_and(|info| info.is_file()) {
        return Err(OwnerError::Store);
    }
    Ok(())
}

fn update(db: &Connection, sql: &str, values: impl rusqlite::Params) -> Local<()> {
    if db.execute(sql, values)? != 1 {
        return Err(OwnerError::Store);
    }
    Ok(())
}

impl Owner {
    pub(crate) fn scope(&self) -> (Uuid, [u8; 32]) {
        (self.network, self.pin)
    }

    /// Bootstrap only a new network. Both files must be new.
    pub fn create(backup: &Path, checkpoint: &Path, network: Uuid, pin: [u8; 32]) -> Local<Self> {
        Self::open(backup, checkpoint, network, pin, true)
    }

    /// Check both files against independently provisioned trust, even at genesis.
    pub fn reopen(backup: &Path, checkpoint: &Path, network: Uuid, pin: [u8; 32]) -> Local<Self> {
        Self::open(backup, checkpoint, network, pin, false)
    }

    fn open(
        backup: &Path,
        checkpoint: &Path,
        network: Uuid,
        pin: [u8; 32],
        create: bool,
    ) -> Local<Self> {
        Configuration::bootstrap(network, Some(pin))?;
        let checkpoint = resolve(checkpoint)?;
        let backup = resolve(backup)?;
        let vault = backup.to_str().ok_or(OwnerError::Store)?;
        if !crate::database_slot(&checkpoint, Some(&backup), create)
            || !crate::database_slot(&backup, Some(&checkpoint), create)
        {
            return Err(OwnerError::Store);
        }
        file(&checkpoint, create)?;
        file(&backup, create)?;
        let mut db = Connection::open_with_flags(
            checkpoint,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.execute("ATTACH DATABASE ?1 AS vault", [vault])?;
        // Cross-file atomicity requires on-disk rollback journals on both files.
        for schema in ["main", "vault"] {
            let mode: String =
                db.query_row(&format!("PRAGMA {schema}.journal_mode"), [], |r| r.get(0))?;
            if mode != "delete" {
                return Err(OwnerError::Store);
            }
            db.execute_batch(&format!("PRAGMA {schema}.synchronous=EXTRA"))?;
        }
        if create {
            let pair = Uuid::new_v4();
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "CREATE TABLE main.checkpoint(
                    id INTEGER PRIMARY KEY CHECK(id=1), pair BLOB NOT NULL,
                    network BLOB NOT NULL, pin BLOB NOT NULL, version BLOB NOT NULL,
                    hash BLOB NOT NULL, intent BLOB
                ) STRICT;
                CREATE TABLE vault.backup(
                    id INTEGER PRIMARY KEY CHECK(id=1), pair BLOB NOT NULL,
                    record BLOB, pending BLOB
                ) STRICT;",
            )?;
            update(
                &tx,
                "INSERT INTO main.checkpoint VALUES(1, ?1, ?2, ?3, zeroblob(8), zeroblob(32), NULL)",
                params![pair.as_bytes(), network.as_bytes(), pin],
            )?;
            update(
                &tx,
                "INSERT INTO vault.backup VALUES(1, ?1, NULL, NULL)",
                [pair.as_bytes()],
            )?;
            tx.commit()?;
        }
        let owner = Self { db, network, pin };
        owner.load()?;
        Ok(owner)
    }

    // One joined read also verifies a pending reservation after a crash.
    fn load(&self) -> Local<State> {
        let (head, intent, bytes, pending) = self.db.query_row(
            "SELECT version, hash, intent, record, pending
             FROM main.checkpoint c JOIN vault.backup b ON c.pair=b.pair
             WHERE c.id=1 AND b.id=1 AND network=?1 AND pin=?2
               AND (record IS NULL OR length(record)<=?3)
               AND (pending IS NULL OR length(pending) BETWEEN 1 AND ?4)",
            params![
                self.network.as_bytes(),
                self.pin,
                MAX_RECORD_BYTES as i64,
                MAX_CIPHERTEXT_BYTES as i64
            ],
            |r| {
                Ok((
                    Head {
                        version: u64::from_be_bytes(r.get(0)?),
                        hash: r.get(1)?,
                    },
                    r.get::<_, Option<[u8; 32]>>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        )?;
        let latest = bytes
            .as_deref()
            .map(|b| SignedSnapshot::from_bytes(self.network, self.pin, b))
            .transpose()?;
        if Head::from_latest(latest.as_ref()) != head
            || pending
                .as_ref()
                .map(|p| <[u8; 32]>::from(Sha256::digest(p)))
                != intent
        {
            return Err(Error::Rollback.into());
        }
        Ok(State {
            head,
            latest,
            pending,
        })
    }

    pub fn head(&self) -> Local<Head> {
        Ok(self.committed()?.head)
    }

    /// Reissue only a committed, independently checkpointed record.
    pub fn latest(&self) -> Local<Option<SignedSnapshot>> {
        Ok(self.committed()?.latest)
    }

    fn committed(&self) -> Local<State> {
        if !self.db.is_autocommit() {
            return Err(OwnerError::Store);
        }
        let state = self.load()?;
        if state.pending.is_some() {
            return Err(OwnerError::Pending);
        }
        Ok(state)
    }

    /// Confirm only a local publication. The caller encrypts before this call.
    pub fn publish(
        &mut self,
        expected: Head,
        ciphertext: Vec<u8>,
        key: &SigningKey,
    ) -> Local<SignedSnapshot> {
        self.reserve(expected, &ciphertext, key)?;
        self.finish(key, Some((expected, &ciphertext)))?
            .ok_or(OwnerError::Store)
    }

    fn reserve(&self, expected: Head, ciphertext: &[u8], key: &SigningKey) -> Local<()> {
        if key.verifying_key().to_bytes() != self.pin {
            return Err(Error::Signature.into());
        }
        if ciphertext.is_empty() {
            return Err(Error::Encoding.into());
        }
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge.into());
        }
        expected.version.checked_add(1).ok_or(Error::Exhausted)?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let state = self.load()?;
        if state.pending.is_some() {
            return Err(OwnerError::Pending);
        }
        if state.head != expected {
            return Err(Error::Conflict.into());
        }
        update(
            &tx,
            "UPDATE vault.backup SET pending=?1 WHERE id=1",
            [ciphertext],
        )?;
        update(
            &tx,
            "UPDATE main.checkpoint SET intent=?1 WHERE id=1",
            [<[u8; 32]>::from(Sha256::digest(ciphertext))],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Complete a reserved write using the same bytes, or return the latest record.
    pub fn resume(&mut self, key: &SigningKey) -> Local<Option<SignedSnapshot>> {
        self.finish(key, None)
    }

    fn finish(
        &self,
        key: &SigningKey,
        request: Option<(Head, &[u8])>,
    ) -> Local<Option<SignedSnapshot>> {
        if key.verifying_key().to_bytes() != self.pin {
            return Err(Error::Signature.into());
        }
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let state = self.load()?;
        if request.is_some_and(|(head, bytes)| {
            head != state.head || Some(bytes) != state.pending.as_deref()
        }) {
            return Err(Error::Conflict.into());
        }
        let Some(pending) = state.pending else {
            return Ok(state.latest);
        };
        // A retry can only repeat the same deterministic Ed25519 signature.
        let record = SignedSnapshot::sign(
            self.network,
            state.head.version,
            state.head.hash,
            pending,
            key,
        )?;
        let next = Self::write_image(&tx, &record)?;
        tx.commit()?;
        if self.head()? != next {
            return Err(Error::Conflict.into());
        }
        Ok(Some(record))
    }

    fn write_image(tx: &Transaction<'_>, record: &SignedSnapshot) -> Local<Head> {
        let next = Head::of(record);
        update(
            tx,
            "UPDATE vault.backup SET record=?1, pending=NULL WHERE id=1",
            [record.to_bytes()],
        )?;
        update(
            tx,
            "UPDATE main.checkpoint SET version=?1, hash=?2, intent=NULL WHERE id=1",
            params![next.version.to_be_bytes(), next.hash],
        )?;
        Ok(next)
    }
}

/// Volatile delivery and activation state of one mirror.
pub struct Mirror {
    state: Configuration,
    head: Head,
    stage: Stage,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Stored,
    Current,
    Applied,
    Verified,
}

impl Mirror {
    pub(crate) fn scope(&self) -> Result<(Uuid, [u8; 32]), Error> {
        Ok((
            self.state.network_id(),
            self.state.owner_key().ok_or(Error::Mode)?,
        ))
    }

    pub fn new(network: Uuid, pin: [u8; 32]) -> Result<Self, Error> {
        Ok(Self {
            state: Configuration::bootstrap(network, Some(pin))?,
            head: Head::GENESIS,
            stage: Stage::Stored,
        })
    }

    pub fn head(&self) -> Head {
        self.head
    }

    pub fn latest(&self) -> Option<&SignedSnapshot> {
        self.state.signed_snapshot()
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Result<Head, Error> {
        self.install(bytes, None)
    }

    /// Only an independently obtained current owner head can bridge missing links.
    pub fn catch_up(&mut self, bytes: &[u8], trusted: Head) -> Result<Head, Error> {
        self.install(bytes, Some(trusted))
    }

    fn install(&mut self, bytes: &[u8], trusted: Option<Head>) -> Result<Head, Error> {
        let record = SignedSnapshot::from_bytes(
            self.state.network_id(),
            self.state.owner_key().ok_or(Error::Mode)?,
            bytes,
        )?;
        let next = Head::of(&record);
        let current = self.head();
        if trusted.is_some_and(|head| head != next) {
            return Err(Error::Conflict);
        }
        if next == current {
            return Ok(current);
        }
        if next.version <= current.version {
            return Err(Error::Rollback);
        }
        if trusted.is_none() || record.expected_version() == current.version {
            self.state.check_link(&record)?;
        }
        self.state.set_verified(record)?;
        self.head = next;
        self.disconnect();
        Ok(next)
    }

    /// Invalidate prior checks on outage, failure or restart.
    pub fn disconnect(&mut self) {
        self.stage = Stage::Stored;
    }

    pub fn confirm_current(&mut self, trusted: Head) -> Result<(), Error> {
        if self.latest().is_none() || self.head() != trusted {
            self.disconnect();
            return Err(Error::Conflict);
        }
        if self.stage == Stage::Stored {
            self.stage = Stage::Current;
        }
        Ok(())
    }

    /// Report a successful application by the host for this exact snapshot.
    pub fn mark_applied(&mut self, head: Head) -> Result<(), Error> {
        if self.head() != head || self.stage == Stage::Stored {
            return Err(Error::Conflict);
        }
        self.stage = Stage::Applied;
        Ok(())
    }

    /// Report a successful post-apply check by the host.
    pub fn mark_verified(&mut self, head: Head) -> Result<(), Error> {
        if self.head() != head || self.stage != Stage::Applied {
            return Err(Error::Conflict);
        }
        self.stage = Stage::Verified;
        Ok(())
    }

    pub fn is_ready(&self, trusted: Head) -> bool {
        self.stage == Stage::Verified && self.head() == trusted
    }
}

#[cfg(test)]
mod tests;
