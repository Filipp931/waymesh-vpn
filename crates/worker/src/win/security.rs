use crate::Error;
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Seek},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
        TOKEN_QUERY, TokenElevation,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, GetDriveTypeW,
        GetFileInformationByHandle, GetVolumeInformationByHandleW,
    },
    System::{
        SystemServices::FILE_PERSISTENT_ACLS,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
        },
        WindowsProgramming::DRIVE_FIXED,
    },
};

pub(super) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn new(sddl: &str) -> Result<Self, Error> {
        let mut ptr = null_mut();
        // SAFETY: the string is NUL terminated. Windows allocates the result.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut ptr,
                null_mut(),
            ) == 0
            {
                return Err(Error::Identity);
            }
        }
        Ok(Self(ptr))
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the conversion API requires LocalFree for this allocation.
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn elevated(process: HANDLE) -> Result<bool, Error> {
    let mut token = null_mut();
    let mut status = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: the process is borrowed for this call. The token handle is
    // owned on success and the output buffer matches the selected class.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(Error::Identity);
        }
        let token = OwnedHandle::from_raw_handle(token);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut status).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) == 0
        {
            return Err(Error::Identity);
        }
    }
    Ok(status.TokenIsElevated != 0)
}

pub(super) fn running(process: &OwnedHandle) -> Result<bool, Error> {
    // SAFETY: test the borrowed process handle without blocking.
    wait_status(unsafe { WaitForSingleObject(process.as_raw_handle(), 0) })
}

fn wait_status(status: u32) -> Result<bool, Error> {
    match status {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        _ => Err(Error::Identity),
    }
}

#[test]
fn only_a_signaled_handle_confirms_exit() {
    use windows_sys::Win32::Foundation::WAIT_FAILED;
    assert_eq!(wait_status(WAIT_TIMEOUT), Ok(true));
    assert_eq!(wait_status(WAIT_OBJECT_0), Ok(false));
    assert_eq!(wait_status(WAIT_FAILED), Err(Error::Identity));
}

pub(super) fn parent(pid: u32) -> Result<OwnedHandle, Error> {
    // SAFETY: acquire a read-only process reference, never inheritable.
    unsafe {
        let process = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        if process.is_null() {
            return Err(Error::Identity);
        }
        Ok(OwnedHandle::from_raw_handle(process))
    }
}

/// Keep each traversed directory open without write or delete sharing.
/// Only ordinary local drive paths are accepted.
pub(super) fn lock_directory(dir: &Path) -> Result<Vec<File>, Error> {
    let mut components = dir.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(Error::Identity);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || components.next() != Some(Component::RootDir) {
        return Err(Error::Identity);
    }
    let mut path = PathBuf::from(prefix.as_os_str());
    path.push(r"\");
    // SAFETY: the buffer contains a terminated local drive root.
    if unsafe { GetDriveTypeW(wide(&path).as_ptr()) } != DRIVE_FIXED {
        return Err(Error::Identity);
    }
    let mut locks = Vec::new();
    for component in components {
        let Component::Normal(name) = component else {
            return Err(Error::Identity);
        };
        path.push(name);
        let lock = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| Error::Identity)?;
        let attrs = lock.metadata().map_err(|_| Error::Identity)?;
        if !attrs.is_dir() || attrs.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Identity);
        }
        locks.push(lock);
    }
    Ok(locks)
}

pub(super) fn lock_file(path: &Path) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| Error::Identity)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file is borrowed and the output structure is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nNumberOfLinks != 1
        || !file.metadata().is_ok_and(|m| m.is_file())
    {
        return Err(Error::Identity);
    }
    Ok(file)
}

pub(super) fn supports_acl(dir: &File) -> bool {
    let mut flags = 0;
    // SAFETY: request only volume flags for the held directory handle.
    unsafe {
        GetVolumeInformationByHandleW(
            dir.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        ) != 0
            && flags & FILE_PERSISTENT_ACLS != 0
    }
}

pub(super) fn digest(mut file: &File) -> io::Result<[u8; 32]> {
    file.rewind()?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    file.rewind()?;
    Ok(hash.finalize().into())
}

pub(super) struct Image {
    pub path: PathBuf,
    pub source: File,
    _parents: Vec<File>,
}

impl Image {
    pub fn current() -> Result<Self, Error> {
        // SAFETY: a process pseudo-handle is valid while this process runs.
        Self::open(unsafe { GetCurrentProcess() })
    }

    pub fn open(process: HANDLE) -> Result<Self, Error> {
        let mut buf = vec![0u16; 32768];
        let mut size = buf.len() as u32;
        // SAFETY: the image path comes from the kernel for the specified
        // process. The output capacity is supplied in UTF-16 code units.
        if unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) } == 0 {
            return Err(Error::Identity);
        }
        let path = PathBuf::from(OsString::from_wide(&buf[..size as usize]));
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::Identity);
        }
        let parents = lock_directory(path.parent().ok_or(Error::Identity)?)?;
        let source = lock_file(&path)?;
        Ok(Self {
            path,
            source,
            _parents: parents,
        })
    }

    pub fn hash(&self) -> Result<[u8; 32], Error> {
        digest(&self.source).map_err(|_| Error::Identity)
    }
}
