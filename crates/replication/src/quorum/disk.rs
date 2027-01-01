//! Each SQLite row is one atomic Raft write. Keeping past batches also lets
//! us check a trusted prefix after a crash between local and external writes.
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{Configuration, Error, validate_entry};
use protobuf::{CodedInputStream, Message as _};
use raft::{
    eraftpb::{Entry, EntryType, HardState},
    storage::MemStorage,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Last independently witnessed durable batch for one specific voter.
/// Store outside the member's rollback domain. This is not a signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberCheckpoint {
    sequence: i64,
    digest: [u8; 32],
}

impl MemberCheckpoint {
    fn next(self, bytes: &[u8]) -> Result<Self, Error> {
        let sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let digest = Sha256::new()
            .chain_update(self.digest)
            .chain_update(sequence.to_be_bytes())
            .chain_update(bytes)
            .finalize()
            .into();
        Ok(Self { sequence, digest })
    }
}

fn identity(state: &Configuration, local: u64, voters: &BTreeSet<u64>) -> Result<Vec<u8>, Error> {
    let network = state.network_id();
    match state.owner_key() {
        Some(key) => serde_json::to_vec(&("waymesh-raft-signed-v1", network, local, voters, key)),
        None => serde_json::to_vec(&("waymesh-raft-v1", network, local, voters)),
    }
    .map_err(|_| Error::Encoding)
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

fn journal_path(path: &Path) -> Result<PathBuf, Error> {
    if path == Path::new(":memory:") {
        return Err(Error::Store);
    }
    // SQLite's Unix NOFOLLOW checks every component, including aliases like
    // /var on macOS. Resolve the trusted directory once, never the file.
    #[cfg(unix)]
    {
        // file_name() would silently strip a trailing directory marker.
        let raw = path.as_os_str().as_encoded_bytes();
        if raw.ends_with(b"/") || raw.ends_with(b"/.") {
            return Err(Error::Store);
        }
        let name = path.file_name().ok_or(Error::Store)?;
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = parent.canonicalize().map_err(|_| Error::Store)?;
        Ok(dir.join(name))
    }
    #[cfg(not(unix))]
    Ok(path.to_owned())
}

fn lock(path: &Path) -> Result<Connection, Error> {
    // Not all SQLite VFS implementations enforce NOFOLLOW (notably Win32).
    if !path.symlink_metadata().is_ok_and(|info| info.is_file()) {
        return Err(Error::Store);
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(Duration::ZERO)?;
    // Refuse memory databases and journals with incompatible durability.
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let locking: String = conn.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |row| row.get(0))?;
    if mode != "delete" || locking != "exclusive" {
        return Err(Error::Store);
    }
    conn.pragma_update(None, "synchronous", "EXTRA")?;
    Ok(conn)
}

const EMPTY: MemberCheckpoint = MemberCheckpoint {
    sequence: 0,
    digest: [0; 32],
};

pub(super) struct Journal {
    db: Connection,
    head: MemberCheckpoint,
}

impl Journal {
    pub(super) fn create(
        path: &Path,
        state: &Configuration,
        local: u64,
        voters: &BTreeSet<u64>,
    ) -> Result<Self, Error> {
        let path = journal_path(path)?;
        if !crate::database_slot(&path, None, true) {
            return Err(Error::Store);
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path).map_err(|_| Error::Store)?;
        let mut db = lock(&path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        tx.execute_batch(
            "CREATE TABLE batches(
            seq INTEGER PRIMARY KEY,
            body BLOB NOT NULL,
            digest BLOB NOT NULL CHECK(length(digest) = 32)
        ) STRICT;",
        )?;
        let header = identity(state, local, voters)?;
        let head = insert(&tx, EMPTY, &header)?;
        tx.commit()?;
        Ok(Self { db, head })
    }

    pub(super) fn reopen(
        path: &Path,
        state: &Configuration,
        local: u64,
        voters: &BTreeSet<u64>,
        trusted: MemberCheckpoint,
    ) -> Result<(Self, MemStorage), Error> {
        let path = journal_path(path)?;
        let mut db = lock(&path)?;
        // Exclusive locking mode retains this lock across commits until close.
        let tx = db.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let mut replay = Replay::default();
        let mut head = EMPTY;
        let mut witnessed = false;
        let header = identity(state, local, voters)?;
        {
            let mut query = tx.prepare("SELECT seq, body, digest FROM batches ORDER BY seq")?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                let body = row.get::<_, Vec<u8>>(1)?;
                head = head.next(&body)?;
                if row.get::<_, i64>(0)? != head.sequence
                    || row.get::<_, [u8; 32]>(2)? != head.digest
                {
                    return Err(Error::Store);
                }
                witnessed |= head == trusted;
                if head.sequence == 1 {
                    if body != header {
                        return Err(Error::Membership);
                    }
                } else {
                    replay.push(&body, state, voters)?;
                }
            }
        }
        if !witnessed {
            return Err(Error::Rollback);
        }
        tx.commit()?;
        let storage = MemStorage::new_with_conf_state((voters.iter().copied(), vec![]));
        storage.wl().append(&replay.log).map_err(|_| Error::Raft)?;
        storage.wl().set_hardstate(replay.hard);
        Ok((Self { db, head }, storage))
    }

    pub(super) fn checkpoint(&self) -> MemberCheckpoint {
        self.head
    }

    #[cfg(test)]
    pub(super) fn disable_writes(&mut self) {
        self.db.pragma_update(None, "query_only", true).unwrap();
    }

    pub(super) fn persist(&mut self, hard: &HardState, entries: &[Entry]) -> Result<(), Error> {
        let mut body = Vec::new();
        hard.write_length_delimited_to_vec(&mut body)
            .map_err(|_| Error::Encoding)?;
        for entry in entries {
            entry
                .write_length_delimited_to_vec(&mut body)
                .map_err(|_| Error::Encoding)?;
        }
        // One autocommit statement covers both HardState and the entire suffix.
        self.head = insert(&self.db, self.head, &body)?;
        Ok(())
    }
}

fn insert(db: &Connection, prev: MemberCheckpoint, body: &[u8]) -> Result<MemberCheckpoint, Error> {
    let next = prev.next(body)?;
    if db.execute(
        "INSERT INTO batches(seq, body, digest) VALUES (?1, ?2, ?3)",
        params![next.sequence, body, next.digest],
    )? != 1
    {
        return Err(Error::Store);
    }
    Ok(next)
}

/// Validate before passing data to Raft, whose memory storage assumes
/// contiguous indices. Only an uncommitted suffix may be overwritten.
#[derive(Default)]
struct Replay {
    hard: HardState,
    log: Vec<Entry>,
}

impl Replay {
    fn push(
        &mut self,
        body: &[u8],
        state: &Configuration,
        voters: &BTreeSet<u64>,
    ) -> Result<(), Error> {
        let mut input = CodedInputStream::from_bytes(body);
        let hard: HardState = input.read_message().map_err(|_| Error::Store)?;
        if hard.term < self.hard.term
            || hard.term == u64::MAX
            || hard.commit < self.hard.commit
            || (hard.vote != 0 && (hard.term == 0 || !voters.contains(&hard.vote)))
            || (hard.term == self.hard.term && self.hard.vote != 0 && hard.vote != self.hard.vote)
        {
            return Err(Error::Store);
        }
        let mut first = true;
        while !input.eof().map_err(|_| Error::Store)? {
            let entry: Entry = input.read_message().map_err(|_| Error::Store)?;
            if first {
                if entry.index <= self.hard.commit || entry.index > self.log.len() as u64 + 1 {
                    return Err(Error::Store);
                }
                self.log.truncate((entry.index - 1) as usize);
                first = false;
            }
            if entry.index != self.log.len() as u64 + 1
                || entry.entry_type.enum_value() != Ok(EntryType::EntryNormal)
                || entry.term == 0
                || entry.term > hard.term
                || self.log.last().is_some_and(|last| entry.term < last.term)
            {
                return Err(Error::Store);
            }
            if !entry.data.is_empty() {
                validate_entry(state.network_id(), state.owner_key(), &entry.data)?;
            }
            self.log.push(entry);
        }
        if hard.commit > self.log.len() as u64 {
            return Err(Error::Store);
        }
        self.hard = hard;
        Ok(())
    }
}
