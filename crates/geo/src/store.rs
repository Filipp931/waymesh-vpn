use crate::{Error, GeoRu, MAX_ENCODED_LEN, registry};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs::{DirBuilder, File, Metadata, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::Ipv4Addr,
    path::PathBuf,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const CACHE: &str = "ru.cache";
const KEY: &str = "cache.key";
const TAG_LIMIT: usize = 128;
const MAC_LEN: usize = 32;
const MAX_FILE: usize = MAC_LEN + MAX_ENCODED_LEN + 2 * (TAG_LIMIT + 1);
const HINTS: &str = "registry.cache";
// Domain separation from ru.cache, whose first byte is a bounded tag length.
const HINTS_MAGIC: &[u8] = b"\xffWRC1";
const HINTS_LIMIT: usize = HINTS_MAGIC.len() + 32 + registry::MAX_RECORDS as usize * 10 + MAC_LEN;

/// Desktop-only metadata. It has no role in routing decisions or worker IPC.
#[derive(Debug, PartialEq)]
pub struct Registrations {
    pub(super) digest: [u8; 32],
    pub(super) ranges: Vec<(u32, u32, [u8; 2])>,
}

impl Registrations {
    /// Registration code for a public IPv4 allocation in this exact release.
    /// This does not establish a server's physical location.
    pub fn country(&self, index: &GeoRu, ip: Ipv4Addr, now: u64) -> Option<&str> {
        let ip = u32::from(ip);
        if self.digest != index.digest
            || !index.is_fresh(now)
            || crate::SPECIAL
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&ip))
        {
            return None;
        }
        let i = self.ranges.partition_point(|&(_, end, _)| end < ip);
        let (start, _, code) = self.ranges.get(i)?;
        if *start > ip || matches!(code, b"ZZ" | b"EU" | b"AP" | b"XX") {
            return None;
        }
        str::from_utf8(code).ok()
    }
}

#[derive(Clone, Debug)]
pub struct GeoStore {
    dir: PathBuf,
}

#[derive(PartialEq)]
pub(super) struct Snapshot {
    pub index: GeoRu,
    pub tags: [String; 2],
}

pub(super) fn valid_tag(tag: &str) -> bool {
    (2..=TAG_LIMIT).contains(&tag.len())
        && tag.starts_with('"')
        && tag.ends_with('"')
        && tag[1..tag.len() - 1]
            .bytes()
            .all(|c| c.is_ascii_graphic() && c != b'"')
}

impl Snapshot {
    fn open(bytes: &[u8], key: &hmac::Key) -> Result<Self, Error> {
        let (payload, mac) = bytes
            .split_at_checked(bytes.len().saturating_sub(MAC_LEN))
            .ok_or(Error::Integrity)?;
        hmac::verify(key, payload, mac).map_err(|_| Error::Integrity)?;
        let mut tags = [String::new(), String::new()];
        let mut input = payload;
        for tag in &mut tags {
            let (&len, rest) = input.split_first().ok_or(Error::Integrity)?;
            let (field, remaining) = rest
                .split_at_checked(len as usize)
                .ok_or(Error::Integrity)?;
            let text = str::from_utf8(field).map_err(|_| Error::Integrity)?;
            if !text.is_empty() && !valid_tag(text) {
                return Err(Error::Integrity);
            }
            *tag = text.to_owned();
            input = remaining;
        }
        let index = GeoRu::decode(input).map_err(|_| Error::Integrity)?;
        Ok(Self { index, tags })
    }

    fn seal(&self, key: &hmac::Key) -> Result<Vec<u8>, Error> {
        let mut signed = Vec::new();
        for tag in &self.tags {
            if !tag.is_empty() && !valid_tag(tag) {
                return Err(Error::Invalid);
            }
            signed.push(tag.len() as u8);
            signed.extend_from_slice(tag.as_bytes());
        }
        signed.extend_from_slice(&self.index.encode());
        signed.extend_from_slice(hmac::sign(key, &signed).as_ref());
        Ok(signed)
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Error::Storage
    }
}

// The parent is an owner-controlled directory. Refuse links at the cache
// directory or file itself, including Windows junctions and reparse points.
fn private(info: &Metadata, directory: bool) -> Result<(), Error> {
    if (directory && !info.is_dir()) || (!directory && !info.is_file()) {
        return Err(Error::Storage);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if info.mode() & 0o077 != 0 || (!directory && info.nlink() != 1) {
            return Err(Error::Storage);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Storage);
        }
    }
    Ok(())
}

impl GeoStore {
    /// Use a dedicated subdirectory inside the private application data directory.
    /// No filesystem access occurs until load or refresh.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn file(&self, name: &str, lock: bool) -> Result<Option<File>, Error> {
        let mut options = OpenOptions::new();
        options.read(true).write(lock).create(lock);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = match options.open(self.dir.join(name)) {
            Ok(file) => file,
            Err(e) if !lock && e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Storage),
        };
        private(&file.metadata()?, false)?;
        Ok(Some(file))
    }

    fn key(&self, create: bool) -> Result<hmac::Key, Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        match self.file(KEY, false)? {
            Some(mut file) if file.metadata()?.len() == 32 => file.read_exact(&mut *key)?,
            None if create => {
                SystemRandom::new()
                    .fill(&mut *key)
                    .map_err(|_| Error::Storage)?;
                self.write(KEY, &*key, false)?;
            }
            _ => return Err(Error::Integrity),
        }
        Ok(hmac::Key::new(hmac::HMAC_SHA256, &*key))
    }

    fn write(&self, name: &str, data: &[u8], replace: bool) -> Result<(), Error> {
        let mut tmp = NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(data)?;
        tmp.as_file().sync_all()?;
        let path = self.dir.join(name);
        if replace {
            tmp.persist(path).map_err(|_| Error::Storage)?;
        } else {
            tmp.persist_noclobber(path).map_err(|_| Error::Storage)?;
        }
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub(super) fn writer(&self) -> Result<File, Error> {
        let builder = &mut DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if let Err(e) = builder.create(&self.dir)
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(Error::Storage);
        }
        private(&self.dir.symlink_metadata()?, true)?;
        let lock = self.file("writer.lock", true)?.ok_or(Error::Storage)?;
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => Error::Busy,
            std::fs::TryLockError::Error(_) => Error::Storage,
        })?;
        Ok(lock)
    }

    fn cached_file(&self, name: &str) -> Result<Option<File>, Error> {
        match self.dir.symlink_metadata() {
            Ok(meta) => private(&meta, true)?,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Storage),
        }
        self.file(name, false)
    }

    pub(super) fn read(&self) -> Result<Option<Snapshot>, Error> {
        let Some(file) = self.cached_file(CACHE)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE {
            return Err(Error::Size);
        }
        Snapshot::open(&bytes, &self.key(false)?).map(Some)
    }

    /// The last verified snapshot may be expired. Use it for status only
    /// until the consumer has checked its deadline.
    pub fn load(&self) -> Result<Option<GeoRu>, Error> {
        self.read().map(|snapshot| snapshot.map(|s| s.index))
    }

    // Both files share the writer lease. An interrupted or failed write can
    // leave an older sidecar, which country() excludes by release digest.
    pub(super) fn save_registrations(&self, hints: &Registrations) -> Result<(), Error> {
        private(&self.dir.symlink_metadata()?, true)?;
        let mut bytes =
            Vec::with_capacity(HINTS_MAGIC.len() + 32 + hints.ranges.len() * 10 + MAC_LEN);
        bytes.extend_from_slice(HINTS_MAGIC);
        bytes.extend_from_slice(&hints.digest);
        for &(lo, hi, country) in &hints.ranges {
            bytes.extend_from_slice(&lo.to_be_bytes());
            bytes.extend_from_slice(&hi.to_be_bytes());
            bytes.extend_from_slice(&country);
        }
        bytes.extend_from_slice(hmac::sign(&self.key(false)?, &bytes).as_ref());
        self.write(HINTS, &bytes, true)
    }

    /// Load the optional, separately authenticated desktop hints. A failure
    /// does not affect the previous format or the GeoRU cache.
    pub fn registrations(&self) -> Result<Option<Registrations>, Error> {
        let Some(file) = self.cached_file(HINTS)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(HINTS_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        if !(HINTS_MAGIC.len() + 32 + MAC_LEN..=HINTS_LIMIT).contains(&bytes.len()) {
            return Err(Error::Size);
        }
        let (payload, tag) = bytes.split_at(bytes.len() - MAC_LEN);
        hmac::verify(&self.key(false)?, payload, tag).map_err(|_| Error::Integrity)?;
        let data = payload.strip_prefix(HINTS_MAGIC).ok_or(Error::Integrity)?;
        let (digest, data) = data.split_at(32);
        if !data.len().is_multiple_of(10) {
            return Err(Error::Invalid);
        }
        let mut ranges = Vec::with_capacity(data.len() / 10);
        let mut previous = None;
        for record in data.chunks_exact(10) {
            let lo = u32::from_be_bytes(record[..4].try_into().unwrap());
            let hi = u32::from_be_bytes(record[4..8].try_into().unwrap());
            let cc = [record[8], record[9]];
            if lo > hi
                || previous.is_some_and(|last| lo <= last)
                || !cc.iter().all(u8::is_ascii_uppercase)
            {
                return Err(Error::Invalid);
            }
            previous = Some(hi);
            ranges.push((lo, hi, cc));
        }
        Ok(Some(Registrations {
            digest: digest.try_into().unwrap(),
            ranges,
        }))
    }

    // Only the update task holding the writer lock can reach this path.
    pub(super) fn commit(
        &self,
        old: Option<&Snapshot>,
        previous: Option<&GeoRu>,
        next: Snapshot,
    ) -> Result<GeoRu, Error> {
        // A restore or directory reset can replace the files under the lock
        // while the network requests are in progress. Never overwrite it.
        if self.read()?.as_ref() != old {
            return Err(Error::Integrity);
        }
        if let Some(old) = old {
            registry::advance(&old.index, &next.index)?;
        }
        // Even after the disk cache disappears, retain the running console's
        // rollback and coverage checks until the next successful publication.
        if let Some(previous) = previous
            && old.is_none_or(|snapshot| &snapshot.index != previous)
        {
            registry::advance(previous, &next.index)?;
        }
        let key = self.key(old.is_none())?;
        self.write(CACHE, &next.seal(&key)?, true)?;
        Ok(next.index)
    }
}
