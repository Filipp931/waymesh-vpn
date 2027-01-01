//! Interactive Windows launch. No login tokens, guest listener or startup writes.
use std::{
    env,
    io::{self, IsTerminal},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
};

use waymesh_access::Error;
use zeroize::Zeroizing;

use crate::{Control, confirmed_password, data_directory, hidden_prompt, http};

type LaunchResult<T> = Result<T, Box<dyn std::error::Error>>;

fn open_owner(
    directory: PathBuf,
    mut prompt: impl FnMut(&str) -> Result<Zeroizing<String>, &'static str>,
) -> LaunchResult<Control> {
    if let Some(control) = Control::open_desktop(&directory)? {
        return Ok(control);
    }
    println!("Create your Waymesh owner password. Input is hidden.");
    loop {
        let Some(value) = confirmed_password(&mut prompt)? else {
            eprintln!("Passwords differ. Please try again.");
            continue;
        };
        match Control::initialize(directory.clone(), &value) {
            Ok(()) => return Control::open(directory),
            Err(Error::WeakPassword) => eprintln!("{}", Error::WeakPassword),
            Err(error) => return Err(error.into()),
        }
    }
}

fn open_browser(url: &str) -> io::Result<()> {
    // Only the bound numeric HTTP origin reaches START. Disable cmd AutoRun
    // and avoid searching for an executable next to the downloaded binary.
    let system = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or(io::ErrorKind::NotFound)?;
    let status = Command::new(system.join(r"System32\cmd.exe"))
        .args(["/d", "/c", "start", "", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Browser launch failed"));
    }
    Ok(())
}

async fn launch(
    control: Control,
    port: u16,
    browser: impl FnOnce(&str) -> io::Result<()> + Send + 'static,
) -> LaunchResult<()> {
    let automatic = !cfg!(test) && env::var_os("WAYMESH_GEORU_MANUAL").is_none();
    http::serve(control, port, None, 0, automatic, |url| {
        println!("Sign in with your owner password. If no tab opens, visit the address above.");
        println!("Keep this window open. Press Ctrl+C to stop. Double-click vpn.exe to restart.");
        let url = url.to_owned();
        tokio::task::spawn_blocking(move || {
            if browser(&url).is_err() {
                eprintln!("Could not open your browser. Open {url} manually.");
            }
        });
    })
    .await
}

fn start() -> LaunchResult<()> {
    let control = open_owner(data_directory(None)?, hidden_prompt)?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(launch(control, 8787, open_browser))
}

pub fn run() -> ExitCode {
    if let Err(error) = start() {
        if error.downcast_ref::<Error>() == Some(&Error::Conflict) {
            eprintln!("This Waymesh data directory is busy. Check for an existing console window.");
        } else {
            eprintln!("Waymesh could not start: {error}");
        }
        if io::stdin().is_terminal() {
            eprintln!("Press Enter to close this window.");
            let _ = io::stdin().read_line(&mut String::new());
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        net::{Ipv4Addr, SocketAddrV4, TcpListener},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::oneshot,
    };
    use uuid::Uuid;

    #[test]
    fn setup_retries_mismatch_and_weak_password_then_reuses_the_owner() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("control");
        let password = Uuid::new_v4().to_string();
        let mut lines = ["first", "second", "short", "short", &password, &password].into_iter();
        let owner = open_owner(dir.clone(), |_| {
            Ok(Zeroizing::new(lines.next().unwrap().into()))
        })
        .unwrap();
        assert!(lines.next().is_none());
        let network = owner.access.network_id().unwrap();
        assert!(open_owner(dir.clone(), |_| panic!("busy directory")).is_err());
        drop(owner);
        let mut reopened = open_owner(dir, |_| panic!("already initialized")).unwrap();
        assert_eq!(reopened.access.network_id().unwrap(), network);
        assert!(
            reopened
                .access
                .login(&password, crate::control::now().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn cancellation_and_damaged_state_do_not_replace_an_owner() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("control");
        assert!(open_owner(dir.clone(), |_| Err("cancelled")).is_err());
        assert!(!dir.exists());
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("recovery.key"), [0; 32]).unwrap();
        assert!(open_owner(dir.clone(), |_| panic!("missing database")).is_err());
        assert!(!dir.join("control.sqlite").exists());
        let path = dir.join("control.sqlite");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("VACUUM")
            .unwrap();
        assert!(path.metadata().unwrap().len() > 0);
        assert!(open_owner(dir.clone(), |_| panic!("empty schema")).is_err());
        assert!(Control::initialize(dir.clone(), &Uuid::new_v4().to_string()).is_err());
        assert_eq!(fs::read(dir.join("recovery.key")).unwrap(), [0; 32]);
        fs::write(dir.join("control.sqlite"), b"broken").unwrap();
        assert!(open_owner(dir, |_| panic!("corrupt database")).is_err());
    }

    #[test]
    fn interrupted_setup_can_resume_but_a_restore_cannot_bootstrap() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_owned();
        assert_eq!(
            Control::initialize(dir.clone(), "short"),
            Err(Error::WeakPassword)
        );
        assert!(Control::open_desktop(&dir).unwrap().is_none());
        fs::write(dir.join("profile-after"), "1").unwrap();
        assert!(open_owner(dir, |_| panic!("restore in progress")).is_err());
    }

    #[test]
    fn browser_only_receives_a_bound_origin_and_failure_keeps_login_required() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().to_owned();
        Control::initialize(dir.clone(), &Uuid::new_v4().to_string()).unwrap();
        let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reserved.local_addr().unwrap().port();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let control = Control::open(dir.clone()).unwrap();
        let (sent, mut received) = oneshot::channel();
        assert!(
            runtime
                .block_on(launch(control, port, |_| {
                    sent.send(()).unwrap();
                    Ok(())
                }))
                .is_err()
        );
        assert_eq!(
            received.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );

        let control = Control::open(dir).unwrap();
        runtime.block_on(async {
            let (sent, received) = oneshot::channel();
            let server = launch(control, 0, |url| {
                sent.send(url.to_owned()).unwrap();
                Err(io::Error::other("simulated failure"))
            });
            let check = async {
                let url = received.await.unwrap();
                let addr: SocketAddrV4 = url.strip_prefix("http://").unwrap().parse().unwrap();
                assert_eq!(*addr.ip(), Ipv4Addr::LOCALHOST);
                assert_ne!(addr.port(), 0);
                let mut stream = TcpStream::connect(addr).await.unwrap();
                let request =
                    format!("GET /api/state HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 401 "));
            };
            tokio::select! {
                result = server => panic!("unexpected server exit: {result:?}"),
                result = tokio::time::timeout(Duration::from_secs(10), check) => result.unwrap(),
            }
        });
    }
}
