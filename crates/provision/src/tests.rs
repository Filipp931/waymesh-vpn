use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use russh::{
    Channel, ChannelId,
    keys::{Algorithm, HashAlg, PrivateKey, PublicKey, ssh_key::LineEnding},
    server::{self, Auth, Session},
};
use tokio::net::TcpListener;
use waymesh_link::{Endpoint, Method};

use super::*;

#[cfg(target_os = "linux")]
mod transactions;

pub(super) fn binary() -> Vec<u8> {
    let mut image = vec![0; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[18] = 62;
    image
}

pub(super) fn ssh_address(port: u16) -> SocketAddr {
    (Ipv4Addr::new(100, 63, 0, 1), port).into()
}

pub(super) fn configuration(port: u16) -> SecretString {
    Endpoint::generate(std::net::Ipv4Addr::LOCALHOST, port)
        .unwrap()
        .config_json()
        .unwrap()
}

pub(super) fn vless_config(port: u16) -> SecretString {
    engine_config(Protocol::Vless, port)
}

pub(super) fn engine_config(protocol: Protocol, port: u16) -> SecretString {
    let (_, relay) = waymesh_engine::generate_pair_for(
        protocol,
        (Ipv4Addr::LOCALHOST, port).into(),
        (Ipv4Addr::UNSPECIFIED, port).into(),
    )
    .unwrap();
    relay.config_json().unwrap()
}

#[test]
fn refuse_ambiguous_engine_inventory_or_trial_ownership() {
    let port = PortRequest {
        id: None,
        port: 9001,
        source: None,
    };
    let ports = [port, PortRequest { port: 9002, ..port }];
    let query = |protocols: &[(u16, Protocol)]| {
        preflight::inventory_with_protocols(ssh_address(22), &ports, 1024, protocols)
    };
    let engine = [(9001, Protocol::Tuic)];
    assert!(query(&engine).is_ok());
    assert!(query(&[(9001, Protocol::Vmess), (9001, Protocol::Tuic)]).is_err());
    assert!(query(&[(9003, Protocol::Wireguard)]).is_err());
    let exit = PortRequest {
        source: Some(Ipv4Addr::new(100, 128, 0, 1)),
        ..port
    };
    let owned = PortRequest {
        id: Some(Uuid::new_v4()),
        ..port
    };
    assert!(preflight::inventory_with_protocols(ssh_address(22), &[exit], 1024, &engine).is_err());
    for port in [exit, owned] {
        assert!(preflight::trial_inventory(ssh_address(22), &[port], 1024, &engine).is_err());
    }
}

#[test]
fn vless_before_login_requires_only_the_exact_managed_server_document() {
    let image = binary();
    let id = Uuid::new_v4();
    let config = vless_config(9001);
    let request = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    assert!(request.config == config.expose_secret().as_bytes());
    let relay = waymesh_engine::ServerConfig::from_json(request.config).unwrap();
    assert!(Request::install(relay.uuid, ssh_address(22), 9001, &config, &image).is_err());
    let command = ssh::command(Script::Relay);
    for secret in [
        relay.key_pem.expose_secret(),
        &relay.uuid.to_string(),
        &relay.certificate_pem,
    ] {
        assert!(!command.contains(secret) && !request.header.contains(secret));
    }
    let addr = (Ipv4Addr::LOCALHOST, 9001).into();
    let (client, local) = waymesh_engine::generate_pair(addr, addr).unwrap();
    let extra = config
        .expose_secret()
        .replacen('{', r#"{"route":"direct","#, 1);
    for bad in [
        local.config_json().unwrap(),
        client.config_json().unwrap(),
        vless_config(9002),
        extra.into(),
        format!("{:4097}", config.expose_secret()).into(),
    ] {
        assert!(Request::install(id, ssh_address(22), 9001, &bad, &image).is_err());
    }
    let port = PortRequest {
        id: None,
        port: 9001,
        source: None,
    };
    for invalid in [&[9002][..], &[9001, 9001]] {
        assert!(
            preflight::inventory_with_vless(ssh_address(22), &[port], image.len(), invalid)
                .is_err()
        );
    }
    let exit = PortRequest {
        source: Some(Ipv4Addr::new(100, 128, 0, 1)),
        ..port
    };
    assert!(
        preflight::inventory_with_vless(ssh_address(22), &[exit], image.len(), &[9001]).is_err()
    );
}

#[test]
fn rejects_bad_inputs_before_ssh() {
    for address in [
        "0.0.0.0:22",
        "127.0.0.1:22",
        "169.254.1.1:22",
        "[::1]:22",
        "192.0.2.1:0",
        "224.0.0.1:22",
    ] {
        assert_eq!(
            validate_address(address.parse().unwrap()),
            Err(Error::Address)
        );
    }
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let image = binary();
    assert!(Request::remove(Uuid::nil()).is_err());
    for (ssh, port) in [(22, 443), (22, 9002), (9001, 9001)] {
        assert!(Request::install(id, ssh_address(ssh), port, &config, &image).is_err());
    }
    assert!(Request::install(id, ssh_address(22), 9001, &config, b"not ELF").is_err());
    for invalid in [
        r#"{"port":9001,"key":"$(whoami)"}"#,
        r#"{"port":9001,"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        r#"{"port":9001,"key":"AQEBAQEBAQEBAQEBAQEBAQ==","method":"2022-blake3-chacha20-poly1305"}"#,
        r#"{"port":9001,"key":"AQEBAQEBAQEBAQEBAQEBAQ==","method":"unknown"}"#,
        r#"{"port":9001,"key":"AAAAAAAAAAAAAAAAAAAAAA==","method":"2022-blake3-aes-128-gcm"}"#,
    ] {
        assert!(Request::install(id, ssh_address(22), 9001, &invalid.into(), &image).is_err());
    }
}

#[test]
fn preflight_accepts_only_requested_ports_fixed_tools_and_known_states() {
    let check = |port| PortRequest {
        id: None,
        source: None,
        port,
    };
    let address = ssh_address(2200);
    for ports in [
        vec![],
        vec![check(22)],
        vec![check(9001); 2],
        vec![check(9002); 17],
    ] {
        assert!(preflight::inventory(address, &ports, 1024).is_err());
    }
    let requested = [check(9001)];
    for reply in [
        "check debian 1 1 1 1 1 0 1 1 tool\n9001 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1 ss ss\n9001 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1 ss\n9001 free allowed\n",
        "check debian 1 1 1 1 1 1 1 1\n9001 unknown unknown\n20001 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 owned allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 incomplete allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 ssh allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9002 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 free allowed\n20002 udp restricted\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 free allowed\n2200 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 free allowed\n20001 free allowed\n20002 free allowed\n",
        "check debian 1 1 1 1 1 0 1 1\n9001 free allowed",
    ] {
        assert!(preflight::parse(reply.as_bytes(), address.port(), &requested).is_err());
    }
    for names in [
        vec![],
        vec!["openssh-server"],
        vec!["iproute2", "iproute2"],
        vec!["iproute2\ngrep"],
    ] {
        assert!(preflight::packages(&names, false).is_err());
    }
}

#[test]
fn variable_key_sizes_preserve_static_command_and_exact_config() {
    let image = binary();
    for method in Method::ALL {
        let endpoint =
            Endpoint::generate_with_method(std::net::Ipv4Addr::LOCALHOST, 9001, method).unwrap();
        let config = endpoint.config_json().unwrap();
        let req = Request::install(Uuid::new_v4(), ssh_address(22), 9001, &config, &image).unwrap();
        assert!(req.config == config.expose_secret().as_bytes());
        assert!(!ssh::command(Script::Relay).contains(endpoint.key.expose_secret()));
        assert!(!req.header.contains(endpoint.key.expose_secret()));
        let oversized = format!("{:1025}", config.expose_secret()).into();
        assert!(
            Request::install(Uuid::new_v4(), ssh_address(22), 9001, &oversized, &image).is_err()
        );
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Normal,
    AlreadyPresent,
    Resumed,
    FalseCreated,
    MissingExit,
    WrongAction,
    TimedOut,
    Inspect,
    Packages,
    Access,
    Key,
}

#[derive(Clone)]
struct Fixture {
    logins: Arc<AtomicUsize>,
    reply: Arc<Mutex<Reply>>,
    user_key: PublicKey,
    received: Vec<u8>,
    expected: Arc<Vec<u8>>,
    id: Uuid,
}

impl server::Handler for Fixture {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        Ok(if user == "root" && password == self.id.to_string() {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        Ok(if user == "root" && key.public_key == &self.user_key {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let script = match *self.reply.lock().unwrap() {
            Reply::Inspect => Script::Preflight,
            Reply::Packages => Script::Packages,
            Reply::Access => Script::Access,
            Reply::Key => Script::OwnerKey,
            _ => Script::Relay,
        };
        assert!(data == ssh::command(script).as_bytes());
        assert!(!ssh::command(script).contains(&self.id.simple().to_string()));
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received.extend_from_slice(data);
        if self.received.starts_with(b"install ")
            && self.received.last() == Some(&b'\n')
            && self.received.iter().filter(|&&b| b == b'\n').count() == 1
        {
            assert!(self.expected.starts_with(&self.received));
            let response = match *self.reply.lock().unwrap() {
                Reply::AlreadyPresent => Some(b"unchanged\n".as_slice()),
                Reply::Resumed => Some(b"resumed\n".as_slice()),
                Reply::FalseCreated => Some(b"created\n".as_slice()),
                _ => None,
            };
            if let Some(response) = response {
                session.data(channel, response)?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                return session.close(channel);
            }
            session.data(channel, b"upl".as_slice())?;
            session.data(channel, b"oad\n".as_slice())?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let reply = *self.reply.lock().unwrap();
        if matches!(reply, Reply::Inspect) && self.received == b"check 22 1024 1\n- 9001 -\n" {
            session.data(
                channel,
                b"check debian 1 1 1 1 1 0 1 1 ss\n9001 unknown unknown\n".as_slice(),
            )?;
        } else if matches!(reply, Reply::Packages) && self.received == b"packages 0 iproute2\n" {
            session.data(channel, b"installed\n".as_slice())?;
        } else if matches!(reply, Reply::Access) && self.received.is_empty() {
            session.data(channel, b"0\n".as_slice())?;
        } else if matches!(reply, Reply::Key)
            && self.received == format!("{}\n", self.user_key.to_openssh().unwrap()).as_bytes()
        {
            session.data(channel, b"added\n".as_slice())?;
        } else if self.received == *self.expected || matches!(reply, Reply::WrongAction) {
            session.data(channel, b"created\n".as_slice())?;
        } else if self.received == format!("remove {}\n", self.id.simple()).as_bytes() {
            session.data(channel, b"unchanged\n".as_slice())?;
        } else {
            session.data(channel, vec![b'x'; 4097])?;
        }
        if !matches!(reply, Reply::MissingExit) {
            session.exit_status_request(
                channel,
                if matches!(reply, Reply::TimedOut) {
                    124
                } else {
                    0
                },
            )?;
        }
        session.eof(channel)?;
        session.close(channel)
    }
}

#[tokio::test]
async fn verifies_host_before_authentication_and_streams_only_over_stdin() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let make_key = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let host = make_key();
    let user = make_key();
    let pin = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let logins = Arc::new(AtomicUsize::new(0));
    let reply = Arc::new(Mutex::new(Reply::Normal));
    let id = Uuid::new_v4();
    let mut image = binary();
    image.resize(3 * 1024 * 1024, 17); // Larger than the initial SSH channel window.
    let config = configuration(9001);
    let request = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let fixture = Fixture {
        logins: logins.clone(),
        reply: reply.clone(),
        user_key: user.public_key().clone(),
        received: Vec::new(),
        expected: Arc::new([request.header.as_bytes(), request.binary, request.config].concat()),
        id,
    };
    let mut server_config = server::Config::default();
    server_config.keys.push(host);
    server_config.auth_rejection_time = Duration::ZERO;
    let settings = Arc::new(server_config);
    let task = tokio::spawn(async move {
        for _ in 0..16 {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(session) = server::run_stream(settings.clone(), socket, fixture.clone()).await
            {
                let _ = session.await;
            }
        }
    });
    // The internal transport can use loopback. The public API forbids it.
    assert_eq!(ssh::discover(address).await.unwrap(), pin);
    let mut target = Target {
        address,
        fingerprint: user.public_key().fingerprint(HashAlg::Sha256).to_string(),
        credential: Credential::Password(id.to_string().into()),
    };
    assert_eq!(
        ssh::run(&target, Request::remove(id).unwrap()).await,
        Err(Error::HostKey)
    );
    assert_eq!(logins.load(Ordering::SeqCst), 0);
    target.fingerprint = pin;
    assert_eq!(ssh::run(&target, request).await, Ok(InstallStatus::Created));
    target.credential =
        Credential::PrivateKey(user.to_openssh(LineEnding::LF).unwrap().to_string().into());
    assert_eq!(
        ssh::run(&target, Request::remove(id).unwrap()).await,
        Ok(InstallStatus::Unchanged)
    );
    assert_eq!(
        ssh::run(&target, Request::remove(Uuid::new_v4()).unwrap()).await,
        Err(Error::Remote)
    );
    assert_eq!(logins.load(Ordering::SeqCst), 3);
    // Even correct output without a final status leaves the result unknown.
    *reply.lock().unwrap() = Reply::MissingExit;
    for request in [
        Request::install(id, ssh_address(22), 9001, &config, &image).unwrap(),
        Request::remove(id).unwrap(),
    ] {
        assert_eq!(ssh::run(&target, request).await, Err(Error::Remote));
    }
    *reply.lock().unwrap() = Reply::WrongAction;
    assert_eq!(
        ssh::run(&target, Request::remove(id).unwrap()).await,
        Err(Error::Remote)
    );
    assert_eq!(logins.load(Ordering::SeqCst), 6);
    *reply.lock().unwrap() = Reply::TimedOut;
    assert_eq!(
        ssh::run(&target, Request::remove(id).unwrap()).await,
        Err(Error::Timeout)
    );
    *reply.lock().unwrap() = Reply::Inspect;
    let ports = [PortRequest {
        id: None,
        port: 9001,
        source: None,
    }];
    let request = preflight::inventory(ssh_address(22), &ports, 1024).unwrap();
    let reply_bytes = ssh::exchange(&target, request).await.unwrap();
    let report = preflight::parse(&reply_bytes, 22, &ports).unwrap();
    assert_eq!(report.packages, ["iproute2"]);
    *reply.lock().unwrap() = Reply::Packages;
    let request = preflight::packages(&report.packages, false).unwrap();
    assert!(ssh::exchange(&target, request).await.is_ok());
    for (mode, expected) in [
        (Reply::AlreadyPresent, Ok(InstallStatus::Unchanged)),
        (Reply::Resumed, Ok(InstallStatus::Created)),
        (Reply::FalseCreated, Err(Error::Remote)),
    ] {
        *reply.lock().unwrap() = mode;
        let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
        assert_eq!(ssh::run(&target, req).await, expected);
    }
    *reply.lock().unwrap() = Reply::Access;
    assert_eq!(
        ssh::exchange(&target, access::access_request())
            .await
            .unwrap(),
        b"0\n"
    );
    *reply.lock().unwrap() = Reply::Key;
    let owner_key = format!("{} owner@test", user.public_key().to_openssh().unwrap());
    let req = access::key_request(&owner_key).unwrap();
    assert_eq!(ssh::exchange(&target, req).await.unwrap(), b"added\n");
    task.await.unwrap();
}
