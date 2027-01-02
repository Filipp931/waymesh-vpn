mod security;
mod stage;

use crate::{
    Error,
    protocol::{self, Reports, Request},
};
use security::{Descriptor, Image, elevated, running, wide};
use stage::Stage;
use std::{
    env,
    ffi::{OsStr, OsString},
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::PathBuf,
    process::{self, Command, ExitCode, Stdio},
    ptr::null_mut,
    sync::OnceLock,
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    runtime::Builder,
    sync::oneshot,
    time::{sleep, timeout},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Storage::FileSystem::SECURITY_ANONYMOUS,
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        SystemInformation::GetSystemDirectoryW,
        Threading::{CREATE_NO_WINDOW, GetCurrentProcess, GetProcessId},
    },
    UI::{
        Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::SW_HIDE,
    },
};

const BOOTSTRAP: &str = "--waymesh-elevate";
const TUNNEL: &str = "--waymesh-tunnel";
const CONNECT: Duration = Duration::from_secs(15);
static CONSOLE: OnceLock<Image> = OnceLock::new();

pub(super) fn available() -> bool {
    CONSOLE.get().is_some()
}

fn system_dir() -> Result<PathBuf, Error> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: the buffer capacity is supplied in UTF-16 code units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(Error::Identity);
    }
    Ok(OsString::from_wide(&buf[..len]).into())
}

fn pipe_name(id: Uuid) -> String {
    format!(r"\\.\pipe\Waymesh-{}", id.simple())
}

struct Listener {
    id: Uuid,
    pipe: NamedPipeServer,
}

impl Listener {
    fn new() -> Result<Self, Error> {
        let id = Uuid::new_v4();
        // Only elevated local Administrators can open the client end. The
        // existing server handle stays with its original, possibly limited owner.
        let descriptor = Descriptor::new("D:P(A;;GRGW;;;BA)")?;
        let mut attributes = descriptor.attributes();
        // SAFETY: both the security attributes and descriptor remain valid
        // through CreateNamedPipeW. Handles are never inherited.
        let pipe = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .reject_remote_clients(true)
                .in_buffer_size(512)
                .out_buffer_size(512)
                .create_with_security_attributes_raw(pipe_name(id), (&raw mut attributes).cast())
        }
        .map_err(|_| Error::Pipe)?;
        Ok(Self { id, pipe })
    }

    async fn control(
        self,
        child: OwnedHandle,
        request: Request,
        mut shutdown: oneshot::Receiver<()>,
        ready: oneshot::Sender<()>,
        reports: Reports,
    ) -> Result<(), Error> {
        // SAFETY: the held process handle prevents PID reuse.
        let expected = unsafe { GetProcessId(child.as_raw_handle()) };
        let result = async {
            if expected == 0 {
                return Err(Error::Identity);
            }
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = exited(&child) => return Err(Error::Identity),
                connection = timeout(CONNECT, self.pipe.connect()) => {
                    connection.map_err(|_| Error::Pipe)?.map_err(|_| Error::Pipe)?;
                }
            }
            let mut pid = 0;
            // SAFETY: query this connected pipe using a writable PID output.
            if unsafe { GetNamedPipeClientProcessId(self.pipe.as_raw_handle(), &mut pid) } == 0
                || pid != expected
                || !running(&child)?
            {
                return Err(Error::Identity);
            }
            protocol::control(self.pipe, request, shutdown, ready, reports).await
        }
        .await;
        // A terminal status alone does not release the child's image or driver.
        if !matches!(timeout(CONNECT, exited(&child)).await, Ok(Ok(()))) {
            return Err(Error::Cleanup);
        }
        result
    }
}

async fn exited(process: &OwnedHandle) -> Result<(), Error> {
    while running(process)? {
        sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// ShellExecuteEx is blocking while the secure desktop awaits consent.
fn elevate(id: Uuid) -> Result<OwnedHandle, Error> {
    let image = CONSOLE.get().ok_or(Error::Identity)?;
    let path = wide(&image.path);
    let params = wide(format!("{BOOTSTRAP} {} {}", process::id(), id.simple()));
    let dir = wide(system_dir()?);
    let verb = wide("runas");
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: path.as_ptr(),
        lpParameters: params.as_ptr(),
        lpDirectory: dir.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: all strings outlive the synchronous call. The process handle
    // requested via SEE_MASK_NOCLOSEPROCESS transfers to OwnedHandle once.
    unsafe {
        if CoInitializeEx(
            null_mut(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        ) < 0
        {
            return Err(Error::Consent);
        }
        let ok = ShellExecuteExW(&mut request);
        CoUninitialize();
        if ok == 0 || request.hProcess.is_null() {
            return Err(Error::Consent);
        }
        Ok(OwnedHandle::from_raw_handle(request.hProcess))
    }
}

pub(super) async fn launch(
    request: Request,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    reports: Reports,
) -> Result<(), Error> {
    let listener = Listener::new()?;
    let id = listener.id;
    // A pending UAC dialog must not hold up the console runtime on shutdown.
    // Cancellation closes the only server end before any key is sent.
    let consent = async {
        let (send, receive) = oneshot::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = send.send(elevate(id));
            })
            .map_err(|_| Error::Consent)?;
        receive.await.map_err(|_| Error::Consent)?
    };
    let child = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = consent => result?,
    };
    listener
        .control(child, request, shutdown, ready, reports)
        .await
}

async fn bootstrap(
    image: Image,
    request: Request,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    reports: Reports,
) -> Result<(), Error> {
    if shutdown.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
        return Ok(());
    }
    let listener = Listener::new()?;
    let system = system_dir()?;
    let root = system.parent().ok_or(Error::Identity)?;
    let mut stage = Stage::create(&image)?;
    let result = async {
        if shutdown.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
            return Ok(());
        }
        let child = Command::new(stage.dir.join("vpn.exe"))
            .arg(TUNNEL)
            .arg(process::id().to_string())
            .arg(listener.id.simple().to_string())
            .current_dir(&stage.dir)
            .env_clear()
            .env("SystemRoot", root)
            .env("WINDIR", root)
            .env("PATH", &system)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|_| Error::Install)?;
        listener
            .control(child.into(), request, shutdown, ready, reports)
            .await
    }
    .await;
    stage.cleanup()?;
    result
}

fn tunnel_error(error: waymesh_tunnel::Error) -> Error {
    use waymesh_tunnel::Error as T;
    match error {
        T::Unsupported => Error::Unavailable,
        T::Driver => Error::Driver,
        T::Conflict => Error::Conflict,
        T::Interface => Error::Interface,
        T::Routing => Error::Routing,
        T::Filtering => Error::Filtering,
        T::Relay => Error::Relay,
        T::Stopped => Error::Tunnel,
        T::Cleanup => Error::Cleanup,
    }
}

async fn worker(install: bool, pid: u32, id: Uuid) -> Result<(), Error> {
    let parent = security::parent(pid)?;
    let pipe = ClientOptions::new()
        .security_qos_flags(SECURITY_ANONYMOUS)
        .open(pipe_name(id))
        .map_err(|_| Error::Pipe)?;
    let mut server = 0;
    // SAFETY: query the connected server's kernel PID, no impersonation.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != pid
        || !running(&parent)?
        || elevated(parent.as_raw_handle())? == install
    {
        return Err(Error::Identity);
    }
    let image = Image::current()?;
    let origin = Image::open(parent.as_raw_handle())?;
    if (install && image.path != origin.path) || image.hash()? != origin.hash()? {
        return Err(Error::Identity);
    }
    if !install {
        stage::verify_location(&image.path)?;
    }
    protocol::serve(pipe, |request, mut shutdown, ready, reports| async move {
        // A retained duplicate of the pipe must never outlive its owner.
        let (stop, closed) = oneshot::channel();
        let task = async {
            if install {
                bootstrap(image, request, closed, ready, reports).await
            } else {
                waymesh_tunnel::run_channels(
                    request.endpoints,
                    request.mode,
                    closed,
                    ready,
                    reports,
                )
                .await
                .map_err(tunnel_error)
            }
        };
        tokio::pin!(task);
        let reason = tokio::select! {
            biased;
            _ = &mut shutdown => Ok(()),
            status = exited(&parent) => status,
            result = &mut task => return result,
        };
        let _ = stop.send(());
        task.await?;
        reason
    })
    .await
}

fn entry(install: bool, mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let pid = args
        .next()
        .and_then(|v| v.to_str()?.parse::<u32>().ok())
        .ok_or(Error::Identity)?;
    let id = args
        .next()
        .and_then(|v| Uuid::parse_str(v.to_str()?).ok())
        .ok_or(Error::Identity)?;
    if args.next().is_some() || pid == 0 || pid == process::id() || stage::DLL.is_empty() {
        return Err(Error::Identity);
    }
    // SAFETY: these settings affect only this dedicated helper process.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0
        || !elevated(unsafe { GetCurrentProcess() })?
    {
        return Err(Error::Identity);
    }
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| Error::Unavailable)?
        .block_on(worker(install, pid, id))
}

pub(super) fn dispatch() -> Option<ExitCode> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().unwrap_or_default();
    let install = if mode == OsStr::new(BOOTSTRAP) {
        true
    } else if mode == OsStr::new(TUNNEL) {
        false
    } else {
        // Pin the executable before serving any requests so a later
        // consent prompt cannot refer to a replacement at this path.
        if (mode.is_empty() || mode == OsStr::new("serve"))
                && !stage::DLL.is_empty()
                // SAFETY: pseudo-handle for this process.
                && elevated(unsafe { GetCurrentProcess() }) == Ok(false)
                && let Ok(image) = Image::current()
        {
            let _ = CONSOLE.set(image);
        }
        return None;
    };
    // Do not install the application logger or expose panic payloads.
    std::panic::set_hook(Box::new(|_| {}));
    Some(if entry(install, args).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
