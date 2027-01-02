use crate::Error;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::PathBuf,
    ptr::null_mut,
};
use windows_sys::Win32::{
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};

const PIN: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

fn program_files() -> Result<PathBuf, Error> {
    let mut raw = null_mut();
    // SAFETY: ask the shell for an allocated, NUL-terminated known-folder
    // path. Copy it before releasing it with the matching COM allocator.
    unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut raw);
        if hr < 0 || raw.is_null() {
            CoTaskMemFree(raw.cast());
            return Err(Error::Driver);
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

pub(super) fn lock() -> Result<(File, PathBuf), Error> {
    if !cfg!(target_arch = "x86_64") {
        return Err(Error::Unsupported);
    }
    let base = program_files()?.canonicalize().map_err(|_| Error::Driver)?;
    let dir = base.join("Waymesh");
    let dll = dir.join("wintun.dll");
    let check = || -> io::Result<Option<File>> {
        // tun 0.8.17 resolves the first existing DLL starting at cwd. Limit
        // this dedicated worker to one trusted directory for its lifetime.
        if env::current_exe()?.canonicalize()?.parent() != Some(&dir)
            || env::current_dir()?.canonicalize()? != dir
            || dll.canonicalize()? != dll
        {
            return Ok(None);
        }
        let mut file = OpenOptions::new().read(true).share_mode(1).open(&dll)?;
        if file.metadata()?.len() != 427_552 {
            return Ok(None);
        }
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        Ok((format!("{:x}", hash.finalize()) == PIN).then_some(file))
    };
    // Keep FILE_SHARE_READ only through adapter creation. The pinned tun
    // feature also checks Authenticode, signer and the loaded file identity.
    let file = check().ok().flatten().ok_or(Error::Driver)?;
    Ok((file, dll))
}
