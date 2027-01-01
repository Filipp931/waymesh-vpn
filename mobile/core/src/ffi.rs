//! The only raw-pointer and descriptor boundary.
use std::{
    fs::File,
    io,
    os::fd::{FromRawFd, RawFd},
    panic::catch_unwind,
    sync::atomic::Ordering,
};

use super::*;

pub(super) fn register(file: File) -> Option<AsyncFd<File>> {
    // SAFETY: File owns the duplicated descriptor exclusively. We never
    // replace, close or transfer the underlying fd during registration.
    unsafe { AsyncFd::register(file).ok() }
}

pub(super) fn duplicate(fd: RawFd) -> io::Result<File> {
    // SAFETY: fcntl checks the supplied integer. Only the new descriptor is
    // owned here. It remains valid until File is dropped on every exit path.
    unsafe {
        let own = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
        if own == -1 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(own);
        let flags = libc::fcntl(own, libc::F_GETFL);
        if flags == -1 || libc::fcntl(own, libc::F_SETFL, flags | libc::O_NONBLOCK) == -1 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_vendor = "apple")]
        {
            let one: libc::c_int = 1;
            if libc::setsockopt(
                own,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                std::ptr::from_ref(&one).cast(),
                std::mem::size_of_val(&one) as libc::socklen_t,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(file)
    }
}

/// # Safety
/// Caller must supply len readable, immutable bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn waymesh_start(fd: i32, json: *const u8, len: usize) -> i32 {
    if json.is_null() || !(1..=MAX_PROFILE).contains(&len) {
        return INVALID_PROFILE;
    }
    // SAFETY: caller provides a borrowed buffer. No reference leaves start.
    let bytes = unsafe { std::slice::from_raw_parts(json, len) };
    catch_unwind(|| start(fd, bytes)).unwrap_or(START_FAILED)
}

#[unsafe(no_mangle)]
pub extern "C" fn waymesh_stop() {
    let _ = catch_unwind(stop);
}

#[unsafe(no_mangle)]
pub extern "C" fn waymesh_status() -> i32 {
    STATUS.load(Ordering::Acquire)
}

#[cfg(test)]
pub(super) fn start_via_abi(fd: i32, json: &[u8]) -> i32 {
    // SAFETY: the slice stays live, unchanged, for the entire call.
    unsafe { waymesh_start(fd, json.as_ptr(), json.len()) }
}

#[cfg(any(target_os = "android", test))]
mod android {
    use super::*;
    use jni::{
        JNIEnv,
        objects::{JByteArray, JClass},
        sys::jint,
    };
    use zeroize::Zeroizing;

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_waymesh_vpn_NativeBridge_start(
        env: JNIEnv,
        _: JClass,
        fd: jint,
        json: JByteArray,
    ) -> jint {
        catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Ok(len) = env.get_array_length(&json) else {
                return INVALID_PROFILE;
            };
            if !(1..=MAX_PROFILE as jint).contains(&len) {
                return INVALID_PROFILE;
            }
            let Ok(bytes) = env.convert_byte_array(&json) else {
                return INVALID_PROFILE;
            };
            start(fd, &Zeroizing::new(bytes))
        }))
        .unwrap_or(START_FAILED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_waymesh_vpn_NativeBridge_stop(_: JNIEnv, _: JClass) {
        waymesh_stop();
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_waymesh_vpn_NativeBridge_status(_: JNIEnv, _: JClass) -> jint {
        waymesh_status()
    }
}
