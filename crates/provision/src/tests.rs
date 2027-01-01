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

pub(super) fn binary() -> Vec<u8> {
    let mut image = vec![0; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[18] = 62;
    image
}

pub(super) fn configuration(port: u16) -> SecretString {
    Endpoint::generate(std::net::Ipv4Addr::LOCALHOST, port)
        .unwrap()
        .config_json()
        .unwrap()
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
        assert!(Request::install(id, ssh, port, &config, &image).is_err());
    }
    assert!(Request::install(id, 22, 9001, &config, b"not ELF").is_err());
    for invalid in [
        r#"{"port":9001,"key":"$(whoami)"}"#,
        r#"{"port":9001,"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        r#"{"port":9001,"key":"AQEBAQEBAQEBAQEBAQEBAQ==","method":"2022-blake3-chacha20-poly1305"}"#,
        r#"{"port":9001,"key":"AQEBAQEBAQEBAQEBAQEBAQ==","method":"unknown"}"#,
        r#"{"port":9001,"key":"AAAAAAAAAAAAAAAAAAAAAA==","method":"2022-blake3-aes-128-gcm"}"#,
    ] {
        assert!(Request::install(id, 22, 9001, &invalid.into(), &image).is_err());
    }
}

#[test]
fn variable_key_sizes_preserve_static_command_and_exact_config() {
    let image = binary();
    for method in Method::ALL {
        let endpoint =
            Endpoint::generate_with_method(std::net::Ipv4Addr::LOCALHOST, 9001, method).unwrap();
        let config = endpoint.config_json().unwrap();
        let req = Request::install(Uuid::new_v4(), 22, 9001, &config, &image).unwrap();
        assert!(req.config == config.expose_secret().as_bytes());
        assert!(!ssh::command().contains(endpoint.key.expose_secret()));
        assert!(!req.header.contains(endpoint.key.expose_secret()));
        let oversized = format!("{:1025}", config.expose_secret()).into();
        assert!(Request::install(Uuid::new_v4(), 22, 9001, &oversized, &image).is_err());
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Normal,
    MissingExit,
    WrongAction,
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
        assert_eq!(data, ssh::command().as_bytes());
        assert!(!ssh::command().contains(&self.id.simple().to_string()));
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received.extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let reply = *self.reply.lock().unwrap();
        if self.received == *self.expected || matches!(reply, Reply::WrongAction) {
            session.data(channel, b"created\n".as_slice())?;
        } else if self.received == format!("remove {}\n", self.id.simple()).as_bytes() {
            session.data(channel, b"unchanged\n".as_slice())?;
        } else {
            session.data(channel, vec![b'x'; 4097])?;
        }
        if !matches!(reply, Reply::MissingExit) {
            session.exit_status_request(channel, 0)?;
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
    let request = Request::install(id, 22, 9001, &config, &image).unwrap();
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
        for _ in 0..8 {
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
        Request::install(id, 22, 9001, &config, &image).unwrap(),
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
    task.await.unwrap();
}
