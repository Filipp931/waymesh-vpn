//! Exercise the actual ELF, including stdin lifetime and the systemd argv.
#![cfg(target_os = "linux")]

use secrecy::ExposeSecret;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};
use waymesh_engine::generate_pair;

fn relay(mode: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_waymesh-relay"));
    command
        .arg(mode)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

#[tokio::test]
async fn vless_probe_only_then_persistent_with_udp_already_occupied() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wildcard = SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port()));
        let (client, server) = generate_pair(addr, wildcard).unwrap();
        let config = server.config_json().unwrap();
        let bytes = config.expose_secret().as_bytes();
        let path = std::env::temp_dir().join(format!("wm-relay-{}", getrandom::u64().unwrap()));
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        // A dry check cannot start the listener or need an available port.
        let check = relay("--check").arg(&path).output().await.unwrap();
        assert!(check.status.success() && check.stdout.is_empty() && check.stderr.is_empty());
        drop(listener);

        let _foreign = UdpSocket::bind(wildcard).await.unwrap();
        let mut trial = relay("--probe-only")
            .arg(addr.port().to_string())
            .spawn()
            .unwrap();
        let mut input = trial.stdin.take().unwrap();
        input.write_all(bytes).await.unwrap();
        input.write_all(b"\n").await.unwrap();
        let mut ready = [0; 6];
        trial
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .await
            .unwrap();
        assert_eq!(&ready, b"ready\n");
        client.probe().await.unwrap();
        drop(input);
        let done = trial.wait_with_output().await.unwrap();
        assert!(done.status.success() && done.stdout.is_empty() && done.stderr.is_empty());

        let mut permanent = relay("--config").arg(&path).spawn().unwrap();
        while TcpStream::connect(addr).await.is_err() {
            assert!(permanent.try_wait().unwrap().is_none());
            tokio::task::yield_now().await;
        }
        fs::remove_file(path).unwrap();
        client.probe().await.unwrap();
        let (tcp, xudp) = client.measure_probe().await.unwrap();
        assert!(tcp.is_some() && xudp.is_some());
        permanent.kill().await.unwrap();
        let done = permanent.wait_with_output().await.unwrap();
        assert!(done.stdout.is_empty() && done.stderr.is_empty());
    })
    .await
    .unwrap();
}

#[test]
fn vless_dry_validation_and_trial_refuse_non_wildcard_or_wrong_port() {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9123));
    let (client, local) = generate_pair(addr, addr).unwrap();
    let (_, relay) = generate_pair(addr, (Ipv4Addr::UNSPECIFIED, addr.port()).into()).unwrap();
    let local = local.config_json().unwrap();
    let client = client.config_json().unwrap();
    let relay = relay.config_json().unwrap();
    for (mode, arg, config) in [
        ("--check", "/dev/stdin", &local),
        ("--check", "/dev/stdin", &client),
        ("--probe-only", "9124", &relay),
    ] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_waymesh-relay"))
            .args([mode, arg])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{}", config.expose_secret()).unwrap();
        let done = child.wait_with_output().unwrap();
        assert!(!done.status.success() && done.stdout.is_empty());
        let error = if mode == "--check" {
            "invalid or unreadable relay configuration\n"
        } else {
            "temporary relay unavailable\n"
        };
        assert!(done.stderr == error.as_bytes());
    }
}
