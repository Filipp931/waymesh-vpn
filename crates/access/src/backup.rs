use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    path::Path,
};

use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use rusqlite::{
    Connection, MAIN_DB, OpenFlags,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AccessStore, Error, Result,
    db::{APPLICATION_ID, network_id, revision},
};

const MAGIC: &[u8] = b"waymesh:access:backup:v1\0";
const MAX_IMAGE: usize = 256 * 1024 * 1024;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_FILE: usize = MAGIC.len() + NONCE_LEN + MAX_IMAGE + TAG_LEN;

/// Keep this key in an independent secret store. Use random bytes, never a password.
pub struct BackupKey(Zeroizing<[u8; 32]>);

impl BackupKey {
    pub fn generate() -> Result<Self> {
        let mut key = Self::from_bytes([0; 32]);
        OsRng
            .try_fill_bytes(key.0.as_mut())
            .map_err(|_| Error::Crypto)?;
        Ok(key)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.expose_bytes().into())
    }
}

/// Store the latest checkpoint in a trusted, rollback-resistant location.
/// The digest pins one exact encrypted image, including its nonce.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCheckpoint {
    pub network_id: Uuid,
    pub revision: u64,
    pub sha256: [u8; 32],
}

fn associated_data(network: Uuid, revision: u64) -> Vec<u8> {
    [MAGIC, network.as_bytes(), &revision.to_be_bytes()].concat()
}

impl AccessStore {
    /// Legacy plaintext export. Use [Self::backup_verified] for portable recovery.
    pub fn backup(&mut self, token: &str, destination: impl AsRef<Path>, now: i64) -> Result<u64> {
        let path = destination.as_ref();
        let file = stage(path)?;
        let mut output =
            Connection::open_with_flags(file.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let (_, captured) = self.snapshot(token, now, &mut output, false)?;
        output.close().map_err(|_| Error::Storage)?;
        publish(file, path)?;
        Ok(captured)
    }

    /// Export a sanitized SQLite image with an independent, external checkpoint.
    /// Encrypted backups are limited to 256 MiB of SQLite pages before encryption.
    pub fn backup_verified(
        &mut self,
        token: &str,
        destination: impl AsRef<Path>,
        key: &BackupKey,
        now: i64,
    ) -> Result<BackupCheckpoint> {
        let mut db = Connection::open_in_memory()?;
        let (network_id, revision) = self.snapshot(token, now, &mut db, true)?;
        let image = db.serialize(MAIN_DB)?;
        if image.len() > MAX_IMAGE {
            return Err(Error::Storage);
        }
        let mut nonce = [0; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let mut sealed = Zeroizing::new(Vec::with_capacity(image.len() + TAG_LEN));
        sealed.extend_from_slice(&image);
        key.cipher()
            .encrypt_in_place(
                XNonce::from_slice(&nonce),
                &associated_data(network_id, revision),
                &mut *sealed,
            )
            .map_err(|_| Error::Crypto)?;
        let path = destination.as_ref();
        let mut file = stage(path)?;
        let mut hash = Sha256::new();
        for part in [MAGIC, &nonce, &sealed[..]] {
            file.write_all(part)?;
            hash.update(part);
        }
        publish(file, path)?;
        Ok(BackupCheckpoint {
            network_id,
            revision,
            sha256: hash.finalize().into(),
        })
    }

    /// Restore only to an unused path in an exclusively controlled directory.
    /// Verify the pinned bytes and AEAD tag before writing or parsing any SQLite data.
    pub fn restore_verified(
        source: impl AsRef<Path>,
        new_destination: impl AsRef<Path>,
        expected_network: Uuid,
        trusted: &BackupCheckpoint,
        key: &BackupKey,
    ) -> Result<Self> {
        if expected_network.is_nil()
            || trusted.network_id != expected_network
            || trusted.revision == 0
        {
            return Err(Error::Incompatible);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        File::open(source)?
            .take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE
            || bytes.len() <= MAGIC.len() + NONCE_LEN + TAG_LEN
            || !bytes.starts_with(MAGIC)
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != trusted.sha256
        {
            return Err(Error::Incompatible);
        }
        let (nonce, payload) = bytes[MAGIC.len()..].split_at_mut(NONCE_LEN);
        let (image, tag) = payload.split_at_mut(payload.len() - TAG_LEN);
        key.cipher()
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                &associated_data(expected_network, trusted.revision),
                image,
                (&*tag).into(),
            )
            .map_err(|_| Error::Incompatible)?;

        let path = new_destination.as_ref();
        // Even a read-only open of a WAL-format image can create -wal and
        // -shm files. Confine these to a fresh directory owned by this call.
        let staging = tempfile::tempdir_in(path.parent().ok_or(Error::Invalid)?)?;
        let mut file = NamedTempFile::new_in(staging.path())?;
        file.write_all(image)?;
        let db = Connection::open_with_flags(file.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")?;
        verify(&db, expected_network, trusted.revision)?;
        db.close().map_err(|_| Error::Storage)?;
        publish(file, path)?;
        staging.close()?;
        Self::open_at_least(path, trusted.revision)
    }

    fn snapshot(
        &mut self,
        token: &str,
        now: i64,
        output: &mut Connection,
        bounded: bool,
    ) -> Result<(Uuid, u64)> {
        let tx = self.owner_read(token, now)?;
        let network = network_id(&tx)?;
        let captured = revision(&tx)?;
        if bounded {
            let size: i64 = tx.query_row(
                "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
                [],
                |r| r.get(0),
            )?;
            if size > MAX_IMAGE as i64 {
                return Err(Error::Storage);
            }
        }
        if !matches!(Backup::new(&tx, output)?.step(-1)?, StepResult::Done) {
            return Err(Error::Storage);
        }
        tx.commit()?;
        output.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA journal_mode=DELETE;
             PRAGMA foreign_keys=ON;
             PRAGMA secure_delete=ON;
             PRAGMA synchronous=FULL;
             BEGIN IMMEDIATE;
             DELETE FROM sessions;
             DELETE FROM invites WHERE NOT EXISTS(
                 SELECT 1 FROM devices WHERE devices.invite_id=invites.id
             );
             COMMIT;",
        )?;
        verify(output, network, captured)?;
        Ok((network, captured))
    }
}

fn verify(db: &Connection, network: Uuid, captured: u64) -> Result<()> {
    let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    let invalid: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
        [],
        |r| r.get(0),
    )?;
    if app != APPLICATION_ID
        || integrity != "ok"
        || invalid
        || network_id(db)? != network
        || revision(db)? != captured
    {
        return Err(Error::Incompatible);
    }
    Ok(())
}

fn stage(path: &Path) -> Result<NamedTempFile> {
    let parent = path.parent().ok_or(Error::Invalid)?;
    Ok(NamedTempFile::new_in(parent)?)
}

fn publish(file: NamedTempFile, path: &Path) -> Result<()> {
    file.as_file().sync_all()?;
    // A prior journal could modify the image on its first SQLite open.
    // Do not remove any sidecar. A dangling symlink is also a conflict.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sibling = path.as_os_str().to_owned();
        sibling.push(suffix);
        match std::fs::symlink_metadata(sibling) {
            Ok(_) => return Err(Error::Conflict),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Storage),
        }
    }
    file.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == ErrorKind::AlreadyExists {
            Error::Conflict
        } else {
            Error::Storage
        }
    })?;
    Ok(())
}
