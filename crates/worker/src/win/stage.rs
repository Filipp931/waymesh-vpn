use super::security::{Descriptor, Image, digest, lock_directory, lock_file, supports_acl, wide};
use crate::Error;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Storage::FileSystem::{CreateDirectoryW, FILE_FLAG_OPEN_REPARSE_POINT},
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

pub(super) const DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wintun.dll"));

fn program_files() -> Result<PathBuf, Error> {
    let mut raw = null_mut();
    // SAFETY: copy the known-folder path before returning the shell allocation.
    unsafe {
        if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut raw) < 0
            || raw.is_null()
        {
            CoTaskMemFree(raw.cast());
            return Err(Error::Install);
        }
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        Ok(path.into())
    }
}

/// One new directory. No reuse, repair, recursive deletion or existing file writes.
pub(super) struct Stage {
    pub dir: PathBuf,
    _parents: Vec<File>,
    directory: Option<File>,
    files: Vec<(PathBuf, Option<File>)>,
    owned: bool,
}

impl Stage {
    pub fn create(image: &Image) -> Result<Self, Error> {
        let base = program_files()?;
        let parents = lock_directory(&base).map_err(|_| Error::Install)?;
        if !parents.last().is_some_and(supports_acl) {
            return Err(Error::Install);
        }
        let dir = base.join("Waymesh");
        let descriptor = Descriptor::new("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")?;
        // SAFETY: descriptor and path remain alive for the call. CreateDirectoryW
        // fails if anything already exists at this exact path.
        if unsafe { CreateDirectoryW(wide(&dir).as_ptr(), &descriptor.attributes()) } == 0 {
            return Err(Error::Install);
        }
        let stage = Self {
            dir,
            _parents: parents,
            directory: None,
            files: Vec::new(),
            owned: true,
        };
        crate::prepare(stage, |stage| stage.populate(image), Self::cleanup)
    }

    fn populate(&mut self, image: &Image) -> Result<(), Error> {
        let mut locks = lock_directory(&self.dir).map_err(|_| Error::Install)?;
        self.directory = Some(locks.pop().ok_or(Error::Install)?);
        self.copy("vpn.exe", &image.source, image.hash()?)?;
        self.copy("wintun.dll", DLL, Sha256::digest(DLL).into())
    }

    fn copy(&mut self, name: &str, mut input: impl Read, expected: [u8; 32]) -> Result<(), Error> {
        let path = self.dir.join(name);
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| Error::Install)?;
        self.files.push((path.clone(), None));
        io::copy(&mut input, &mut file)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Install)?;
        drop(file);
        let locked = lock_file(&path).map_err(|_| Error::Install)?;
        if digest(&locked).map_err(|_| Error::Install)? != expected {
            return Err(Error::Install);
        }
        self.files.last_mut().unwrap().1 = Some(locked);
        Ok(())
    }

    pub fn cleanup(&mut self) -> Result<(), Error> {
        if !self.owned {
            return Ok(());
        }
        // Never retry a failed path-based deletion from Drop. The path
        // might have changed after releasing our exclusive handles.
        self.owned = false;
        let mut failed = false;
        for (path, file) in self.files.drain(..) {
            drop(file);
            failed |= fs::remove_file(path).is_err();
        }
        drop(self.directory.take());
        failed |= fs::remove_dir(&self.dir).is_err();
        if failed { Err(Error::Cleanup) } else { Ok(()) }
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

pub(super) fn verify_location(path: &Path) -> Result<(), Error> {
    let expected = program_files()?.join("Waymesh");
    if path != expected.join("vpn.exe")
        || std::env::current_dir()
            .and_then(|path| path.canonicalize())
            .map_err(|_| Error::Install)?
            != expected.canonicalize().map_err(|_| Error::Install)?
    {
        return Err(Error::Install);
    }
    Ok(())
}
