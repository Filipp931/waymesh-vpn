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
    net::{TcpListener, UdpSocket},
    process::Command,
    time::timeout,
};
use waymesh_engine::{Protocol, Transport, generate_pair_for};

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

// Keep the other transport occupied throughout both runs. Reading the
// kernel's socket table avoids racing a UDP server with a second bind.
async fn exercise(protocol: Protocol) {
    let (tcp, udp, wildcard) = loop {
        let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let wildcard = tcp.local_addr().unwrap();
        match UdpSocket::bind(wildcard).await {
            Ok(udp) => break (tcp, udp, wildcard),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("bind: {e}"),
        }
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, wildcard.port()));
    let (client, server) = generate_pair_for(protocol, addr, wildcard).unwrap();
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
    let (table, state) = match protocol.transport() {
        Transport::Tcp => {
            drop(tcp);
            ("/proc/net/tcp", "0A")
        }
        Transport::Udp => {
            drop(udp);
            ("/proc/net/udp", "07")
        }
    };
    let socket = format!("00000000:{:04X}", addr.port());
    let listening = || {
        fs::read_to_string(table).unwrap().lines().any(|row| {
            let mut fields = row.split_ascii_whitespace();
            fields.nth(1) == Some(socket.as_str()) && fields.nth(1) == Some(state)
        })
    };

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
    assert!(listening(), "{protocol} wrong listener");
    client.probe().await.unwrap();
    drop(input);
    let done = trial.wait_with_output().await.unwrap();
    assert!(done.status.success() && done.stdout.is_empty() && done.stderr.is_empty());
    assert!(!listening(), "{protocol} left a trial socket");

    let mut permanent = relay("--config").arg(&path).spawn().unwrap();
    while !listening() {
        assert!(permanent.try_wait().unwrap().is_none());
        tokio::task::yield_now().await;
    }
    fs::remove_file(path).unwrap();
    client.probe().await.unwrap();
    let (tcp, udp) = client.measure_probe().await.unwrap();
    assert!(
        tcp.is_some() && udp.is_some(),
        "{protocol} TCP={tcp:?} UDP={udp:?}"
    );
    permanent.kill().await.unwrap();
    let done = permanent.wait_with_output().await.unwrap();
    assert!(done.stdout.is_empty() && done.stderr.is_empty());
    assert!(!listening());
}

#[tokio::test]
async fn probe_only_then_persistent_with_other_transport_occupied() {
    for protocol in Protocol::ALL {
        timeout(Duration::from_secs(30), exercise(protocol))
            .await
            .unwrap_or_else(|_| panic!("timed out: {protocol}"));
    }
}

#[test]
fn dry_validation_and_trial_refuse_non_wildcard_or_wrong_port() {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9123));
    for protocol in Protocol::ALL {
        let (client, local) = generate_pair_for(protocol, addr, addr).unwrap();
        let (_, relay) =
            generate_pair_for(protocol, addr, (Ipv4Addr::UNSPECIFIED, addr.port()).into()).unwrap();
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
}
