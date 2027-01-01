use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use uuid::Uuid;
use waymesh_access::{AccessStore, BackupCheckpoint, BackupKey, Error, PROOF_WINDOW_SECS, Result};
use zeroize::Zeroizing;

use crate::routes::Routing;

const DATABASE: &str = "control.sqlite";
const KEY: &str = "recovery.key";
const PROOF_START: &str = "profile-after";

pub fn now() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Storage)?
        .as_secs()
        .try_into()
        .map_err(|_| Error::Storage)
}

fn private_dir(path: &Path, recursive: bool) -> Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(recursive).create(path)?;
    Ok(())
}

fn private_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut open = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open.write(true).create_new(true).open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn key_at(path: &Path) -> Result<BackupKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut file = File::open(path)?;
    if file.metadata()?.len() != 32 {
        return Err(Error::Storage);
    }
    file.read_exact(key.as_mut())?;
    Ok(BackupKey::from_bytes(*key))
}

struct DirectoryLock(File);

impl Drop for DirectoryLock {
    fn drop(&mut self) {
        // A child between fork and exec can briefly share the open file
        // description. Closing our descriptor alone can leave it locked.
        let _ = self.0.unlock();
    }
}

// One local adapter owns both connections. This also serializes ACL checks
// and policy edits across processes using the same private data directory.
fn lock_directory(dir: &Path) -> Result<DirectoryLock> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("control.lock"))?;
    file.try_lock().map_err(|_| Error::Conflict)?;
    Ok(DirectoryLock(file))
}

fn routing_connection(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    Ok(db)
}

// An empty SQLite file can acquire a provisional schema in open_at_least
// before the revision check rolls it back. Verify the committed state alone.
fn pending_setup(path: &Path) -> Result<bool> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    Ok(db.query_row(
        "SELECT revision = 0 AND NOT EXISTS(SELECT 1 FROM owner)
         FROM control JOIN network USING(id) WHERE id = 1",
        [],
        |row| row.get(0),
    )?)
}

pub struct Control {
    pub vault: crate::vps::Vault,
    pub access: AccessStore,
    pub db: Connection,
    pub profile_after: i64,
    directory: PathBuf,
    // Drop last, after both SQLite connections close.
    _lock: DirectoryLock,
}

#[derive(Serialize)]
pub struct Archive {
    pub(crate) filename: String,
    pub(crate) checkpoint: String,
    pub(crate) network_id: Uuid,
    control_revision: u64,
}

impl Control {
    pub fn geo_store(&self) -> waymesh_geo::GeoStore {
        waymesh_geo::GeoStore::new(self.directory.join("geo"))
    }

    // Missing files, interrupted setup and failed recovery must stay distinct.
    // Only an empty store can go through the ordinary owner bootstrap again.
    #[cfg(windows)]
    pub fn open_desktop(
        directory: &Path,
    ) -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        let path = directory.join(DATABASE);
        if !path.try_exists()? {
            if directory.join(KEY).try_exists()? || directory.join(PROOF_START).try_exists()? {
                return Err(Error::Incompatible.into());
            }
            return Ok(None);
        }
        match Self::open(directory.to_owned()) {
            Ok(control) => Ok(Some(control)),
            Err(error)
                if error.downcast_ref::<Error>() == Some(&Error::Rollback)
                    && !directory.join(PROOF_START).try_exists()?
                    && pending_setup(&path)? =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub fn initialize(directory: PathBuf, password: &str) -> Result<()> {
        private_dir(&directory, true)?;
        let _lock = lock_directory(&directory)?;
        let path = directory.join(DATABASE);
        // A failed restore or a lost database must not silently become a
        // different network using the previous recovery key.
        let key = directory.join(KEY);
        if directory.join(PROOF_START).try_exists()? {
            return Err(Error::Incompatible);
        }
        // Recheck under the directory lock after the interactive prompt.
        if key.try_exists()? {
            if !path.try_exists()? {
                return Err(Error::Incompatible);
            }
            if !pending_setup(&path)? {
                return Err(Error::AlreadyInitialized);
            }
        }
        let mut access = AccessStore::open(&path)?;
        if access.control_revision()? != 0 {
            return Err(Error::AlreadyInitialized);
        }
        Routing::install(&mut routing_connection(&path)?)?;
        if key.try_exists()? {
            key_at(&key)?;
        } else {
            private_file(&key, BackupKey::generate()?.expose_bytes())?;
        }
        access.bootstrap_owner(password, now()?)
    }

    pub fn open(directory: PathBuf) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let path = directory.join(DATABASE);
        if !path.is_file() {
            return Err("No local database. Run vpn init first.".into());
        }
        let lock = lock_directory(&directory)?;
        let access = AccessStore::open_at_least(&path, 1)?;
        let db = routing_connection(&path)?;
        Routing::read(&db)?;
        let vault = crate::vps::Vault::open(&db)?;
        let guard = directory.join(PROOF_START);
        let profile_after = if guard.try_exists()? {
            fs::read_to_string(guard)?.parse::<i64>()?
        } else {
            0
        };
        Ok(Self {
            vault,
            access,
            db,
            profile_after,
            directory,
            _lock: lock,
        })
    }

    pub fn backup(&mut self, token: &str, time: i64) -> Result<Archive> {
        self.access.list_groups(token, time)?;
        let id = Uuid::new_v4();
        let filename = format!("backups/{id}.wmbackup");
        let checkpoint = format!("checkpoints/{id}.json");
        let key = key_at(&self.directory.join(KEY))?;
        private_dir(&self.directory.join("backups"), true)?;
        private_dir(&self.directory.join("checkpoints"), true)?;
        let trusted =
            self.access
                .backup_verified(token, self.directory.join(&filename), &key, time)?;
        let metadata = serde_json::to_vec(&trusted).map_err(|_| Error::Storage)?;
        private_file(&self.directory.join(&checkpoint), &metadata)?;
        Ok(Archive {
            filename,
            checkpoint,
            network_id: trusted.network_id,
            control_revision: trusted.revision,
        })
    }

    pub fn restore(
        directory: PathBuf,
        archive: PathBuf,
        checkpoint: PathBuf,
        key: PathBuf,
        network: Uuid,
    ) -> Result<()> {
        let key = key_at(&key)?;
        let trusted: BackupCheckpoint = serde_json::from_reader(File::open(checkpoint)?.take(4096))
            .map_err(|_| Error::Invalid)?;
        if trusted.network_id != network {
            return Err(Error::Invalid);
        }
        // Never restore over a live data directory. Persist the proof barrier
        // before any database becomes available, including across restarts.
        private_dir(&directory, false)?;
        let _lock = lock_directory(&directory)?;
        let profile_after = now()?
            .checked_add(2 * PROOF_WINDOW_SECS + 1)
            .ok_or(Error::Storage)?;
        private_file(
            &directory.join(PROOF_START),
            profile_after.to_string().as_bytes(),
        )?;
        private_file(&directory.join(KEY), BackupKey::generate()?.expose_bytes())?;
        let path = directory.join(DATABASE);
        let _access = AccessStore::restore_verified(archive, &path, network, &trusted, &key)?;
        Routing::read(&routing_connection(&path)?)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[test]
fn directory_owner_releases_lock_even_with_an_inherited_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let owner = lock_directory(dir.path()).unwrap();
    let inherited = owner.0.try_clone().unwrap();
    assert!(matches!(lock_directory(dir.path()), Err(Error::Conflict)));
    drop(owner);
    let next = lock_directory(dir.path()).unwrap();
    drop(inherited);
    assert!(matches!(lock_directory(dir.path()), Err(Error::Conflict)));
    drop(next);
    assert!(lock_directory(dir.path()).is_ok());
}
