use std::{fs::OpenOptions, path::Path, time::Duration};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use uuid::Uuid;

use crate::{Error, Result, auth::authorize};

pub(crate) const APPLICATION_ID: i64 = 0x574D4143; // WMAC

/// Own one connection per blocking worker. Transactions do not cross API calls.
pub struct AccessStore {
    pub(crate) db: Connection,
}

impl AccessStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_at_least(path, 0)
    }

    /// Supply a trusted revision kept separately from the database being restored.
    /// A positive minimum also disables automatic creation of a missing database.
    pub fn open_at_least(path: impl AsRef<Path>, min_revision: u64) -> Result<Self> {
        let path = path.as_ref();
        if min_revision == 0 {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            if let Err(e) = options.open(path)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(Error::Storage);
            }
        }
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app: i64 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match (app, version) {
            (0, 0) => {
                let empty: bool =
                    tx.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
                        r.get(0)
                    })?;
                if !empty {
                    return Err(Error::Incompatible);
                }
                tx.execute_batch(include_str!("../migrations/001_access.sql"))?;
            }
            (APPLICATION_ID, 1 | 2) => {}
            _ => return Err(Error::Incompatible),
        }
        if version < 2 {
            tx.execute_batch(include_str!("../migrations/002_profile_clock.sql"))?;
            tx.execute(
                "INSERT INTO network(id, uuid) VALUES (1, ?1)",
                [Uuid::new_v4().to_string()],
            )?;
        }
        if revision(&tx)? < min_revision {
            return Err(Error::Rollback);
        }
        tx.commit()?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        Ok(Self { db })
    }

    pub fn control_revision(&self) -> Result<u64> {
        revision(&self.db)
    }

    pub fn network_id(&self) -> Result<Uuid> {
        network_id(&self.db)
    }

    pub(crate) fn write(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    pub(crate) fn owner_change(&mut self, token: &str, now: i64) -> Result<Transaction<'_>> {
        let tx = self.write()?;
        authorize(&tx, token, now)?;
        Ok(tx)
    }

    pub(crate) fn owner_read(&mut self, token: &str, now: i64) -> Result<Transaction<'_>> {
        let tx = self.db.transaction()?;
        authorize(&tx, token, now)?;
        Ok(tx)
    }
}

pub(crate) fn network_id(db: &Connection) -> Result<Uuid> {
    Ok(db.query_row("SELECT uuid FROM network WHERE id=1", [], |r| read_id(r, 0))?)
}

pub(crate) fn revision(db: &Connection) -> Result<u64> {
    Ok(
        db.query_row("SELECT revision FROM control WHERE id=1", [], |r| {
            read_version(r, 0)
        })?,
    )
}

pub(crate) fn read_version(r: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    r.get::<_, i64>(index)?
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

pub(crate) fn commit_change(tx: Transaction<'_>) -> Result<()> {
    if tx.execute("UPDATE control SET revision=revision+1 WHERE id=1", [])? != 1 {
        return Err(Error::Storage);
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn read_id(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<uuid::Uuid> {
    let value: String = row.get(index)?;
    uuid::Uuid::parse_str(&value).map_err(|_| rusqlite::Error::InvalidQuery)
}
