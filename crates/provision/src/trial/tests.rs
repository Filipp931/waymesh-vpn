use super::*;

#[test]
fn medians_require_all_three_rounds_per_transport() {
    let ms = |value| Some(Duration::from_millis(value));
    let samples = [(ms(9), ms(3)), (ms(4), ms(8)), (ms(1), ms(2))];
    assert_eq!(
        TrialReport::from_samples(samples),
        TrialReport {
            median_ms: Some(8),
            tcp_ms: Some(4),
            udp_ms: Some(3)
        }
    );
    let report = TrialReport::from_samples([samples[0], (None, ms(8)), samples[2]]);
    assert_eq!(report.median_ms, None);
    assert_eq!(report.tcp_ms, None);
    assert_eq!(report.udp_ms, Some(3));
}

use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::{Credential, tests::binary};
use russh::{
    ChannelId,
    keys::{Algorithm, HashAlg, PrivateKey},
    server::{self, Auth},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::oneshot,
    task::JoinHandle,
};

#[tokio::test]
async fn reject_unsafe_parameters_before_ssh() {
    let target = Target {
        address: crate::tests::ssh_address(2222),
        fingerprint: String::new(),
        credential: Credential::Password("".into()),
    };
    let id = Uuid::new_v4();
    for (id, port, image) in [
        (id, 2222, binary()),
        (id, 1023, binary()),
        (Uuid::nil(), 9001, binary()),
        (Uuid::from_u128(1), 9001, binary()),
        (id, 9001, vec![]),
    ] {
        assert_eq!(
            trial(&target, id, port, Method::default(), &image).await,
            Err(Error::Input)
        );
        assert_eq!(
            trial_vless(&target, id, port, &image).await,
            Err(Error::Input)
        );
    }
    for (id, port) in [(Uuid::nil(), 9001), (id, 2222), (id, 1023)] {
        assert_eq!(
            cleanup_trial(&target, id, port, TrialTransport::Shadowsocks).await,
            Err(Error::Input)
        );
    }
}

type ServerChannel = Channel<server::Msg>;

struct Server {
    channel: Option<oneshot::Sender<ServerChannel>>,
    logins: Arc<AtomicUsize>,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        assert!(user == "root" && password == "fixture");
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: ServerChannel,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        assert!(self.channel.take().unwrap().send(channel).is_ok());
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert!(data == ssh::command(Script::Trial).as_bytes());
        session.channel_success(channel)
    }
}

struct Fixture {
    target: Target,
    channel: oneshot::Receiver<ServerChannel>,
    task: JoinHandle<()>,
    logins: Arc<AtomicUsize>,
}

async fn fixture() -> Fixture {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let target = Target {
        address: listener.local_addr().unwrap(),
        fingerprint: host.public_key().fingerprint(HashAlg::Sha256).to_string(),
        credential: Credential::Password("fixture".into()),
    };
    let mut config = server::Config::default();
    config.keys.push(host);
    config.auth_rejection_time = Duration::ZERO;
    let (tx, channel) = oneshot::channel();
    let logins = Arc::new(AtomicUsize::new(0));
    let handler = Server {
        channel: Some(tx),
        logins: logins.clone(),
    };
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = server::run_stream(Arc::new(config), socket, handler).await {
            let _ = session.await;
        }
    });
    Fixture {
        target,
        channel,
        task,
        logins,
    }
}

async fn expect(channel: &mut ServerChannel, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        match channel.wait().await {
            Some(ChannelMsg::Exec { .. }) => {}
            Some(ChannelMsg::Data { data }) => {
                assert!(bytes.starts_with(&data));
                bytes = &bytes[data.len()..];
            }
            _ => panic!("missing stdin"),
        }
    }
}

async fn upload(channel: &mut ServerChannel, id: Uuid, endpoint: &Endpoint, binary: &[u8]) {
    let test = Trial::shadowsocks(endpoint.clone(), binary).unwrap();
    let line = header(id, Action::Start(&test));
    assert!(!line.contains(endpoint.key.expose_secret()));
    assert!(!ssh::command(Script::Trial).contains(endpoint.key.expose_secret()));
    expect(channel, line.as_bytes()).await;
    channel.data(b"upl".as_slice()).await.unwrap();
    channel.data(b"oad\n".as_slice()).await.unwrap();
    let config = endpoint.config_json().unwrap();
    expect(
        channel,
        &[binary, config.expose_secret().as_bytes(), b"\n"].concat(),
    )
    .await;
}

async fn finish(channel: &mut ServerChannel, status: Option<u32>, reply: &[u8]) {
    channel.data(reply).await.unwrap();
    if let Some(code) = status {
        channel.exit_status(code).await.unwrap();
    }
    channel.eof().await.unwrap();
    channel.close().await.unwrap();
}

#[tokio::test]
async fn expiry_during_upload_requires_the_cleanup_marker_and_exit_status() {
    timeout(Duration::from_secs(30), async {
        let image = vec![0u8; 4 * 1024 * 1024];
        let test = Trial::engine(Protocol::Vless, Ipv4Addr::LOCALHOST, 9001, &image).unwrap();
        for (status, reply, expected) in [
            (Some(46), "clean\n", Error::Service),
            (None, "clean\n", Error::Cleanup),
            (Some(46), "", Error::Cleanup),
        ] {
            let id = Uuid::new_v4();
            let fixture = fixture().await;
            let server = async {
                let mut channel = fixture.channel.await.unwrap();
                expect(&mut channel, header(id, Action::Start(&test)).as_bytes()).await;
                channel.data(b"upload\n".as_slice()).await.unwrap();
                assert!(matches!(
                    channel.wait().await,
                    Some(ChannelMsg::Data { .. })
                ));
                finish(&mut channel, status, reply.as_bytes()).await;
            };
            let client = exchange(&fixture.target, id, Action::Start(&test), async |_| {
                panic!("an expired upload must never start measurements")
            });
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result, Err(expected));
            fixture.task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn engine_trial_exchanges_independent_credentials_and_three_real_probe_pairs() {
    use waymesh_engine::{Egress, ServerConfig, Transport};
    for protocol in Protocol::ALL {
        timeout(Duration::from_secs(30), async {
            let local = (Ipv4Addr::LOCALHOST, 0);
            let addr = match protocol.transport() {
                Transport::Tcp => TcpListener::bind(local)
                    .await
                    .unwrap()
                    .local_addr()
                    .unwrap(),
                Transport::Udp => UdpSocket::bind(local).await.unwrap().local_addr().unwrap(),
            };
            let image = binary();
            let id = Uuid::new_v4();
            let test = Trial::engine(protocol, Ipv4Addr::LOCALHOST, addr.port(), &image).unwrap();
            let next = Trial::engine(protocol, Ipv4Addr::LOCALHOST, addr.port(), &image).unwrap();
            let server_config = |t: &Trial<'_>| {
                ServerConfig::from_relay_json(t.config.expose_secret().as_bytes()).unwrap()
            };
            let relay = server_config(&test);
            let other = server_config(&next);
            assert!(relay.uuid != id && relay.uuid != other.uuid);
            assert_eq!(relay.protocol, protocol);
            if protocol != Protocol::Wireguard {
                assert!(relay.certificate_pem != other.certificate_pem);
            }
            let line = header(id, Action::Start(&test));
            assert!(line.ends_with(&format!(" {protocol}\n")));
            let cleanup = header(id, Action::Cleanup(addr.port(), protocol.into()));
            assert!(cleanup.ends_with(&format!(" {protocol}\n")));
            for secret in [
                relay.key_pem.expose_secret(),
                &relay.uuid.to_string(),
                test.config.expose_secret(),
            ] {
                if secret.is_empty() {
                    continue;
                }
                assert!(!line.contains(secret) && !ssh::command(Script::Trial).contains(secret));
            }
            let fixture = fixture().await;
            let server = async {
                let mut channel = fixture.channel.await.unwrap();
                expect(&mut channel, line.as_bytes()).await;
                channel.data(b"upload\n".as_slice()).await.unwrap();
                expect(
                    &mut channel,
                    &[test.binary, test.config.expose_secret().as_bytes(), b"\n"].concat(),
                )
                .await;
                let running = relay.start(Egress::ProbesOnly).await.unwrap();
                channel.data(b"ready\n".as_slice()).await.unwrap();
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Eof)));
                running.stop().await.unwrap();
                finish(&mut channel, Some(0), b"clean\n").await;
            };
            let client = exchange(
                &fixture.target,
                id,
                Action::Start(&test),
                TrialReport::measure,
            );
            let (report, ()) = tokio::join!(client, server);
            let report = report.unwrap();
            assert!(
                report.median_ms.is_some() && report.tcp_ms.is_some() && report.udp_ms.is_some(),
                "{protocol}: {report:?}"
            );
            fixture.task.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn protocol_requires_both_probe_completion_and_confirmed_removal() {
    timeout(Duration::from_secs(30), async {
        let endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 9001).unwrap();
        let image = binary();
        let report = TrialReport {
            tcp_ms: Some(5),
            ..TrialReport::default()
        };
        for (event, status, tail, expected) in [
            ("ready\n", Some(0), "clean\n", Ok(report)),
            ("ready\n", None, "clean\n", Err(Error::Cleanup)),
            ("ready\n", Some(0), "other\n", Err(Error::Cleanup)),
            ("ready\n", Some(47), "clean\n", Err(Error::Cleanup)),
            ("refused\n", Some(46), "clean\n", Err(Error::Service)),
        ] {
            let id = Uuid::new_v4();
            let fixture = fixture().await;
            let server = async {
                let mut channel = fixture.channel.await.unwrap();
                upload(&mut channel, id, &endpoint, &image).await;
                channel.data(event.as_bytes()).await.unwrap();
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Eof)));
                finish(&mut channel, status, tail.as_bytes()).await;
            };
            let test = Trial::shadowsocks(endpoint.clone(), &image).unwrap();
            let client = exchange(&fixture.target, id, Action::Start(&test), async |_| {
                assert_eq!(event, "ready\n");
                report
            });
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result, expected);
            fixture.task.await.unwrap();
            assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn abort_disconnects_and_cleanup_reauthenticates_without_uploading() {
    timeout(Duration::from_secs(20), async {
        let id = Uuid::new_v4();
        let endpoint = Endpoint::generate(Ipv4Addr::LOCALHOST, 9001).unwrap();
        let image = binary();
        let active = fixture().await;
        let server = async {
            let mut channel = active.channel.await.unwrap();
            upload(&mut channel, id, &endpoint, &image).await;
            channel.data(b"ready\n".as_slice()).await.unwrap();
        };
        let (tx, rx) = oneshot::channel();
        let test = Trial::shadowsocks(endpoint.clone(), &image).unwrap();
        let client = async {
            tokio::select! {
                _ = exchange(&active.target, id, Action::Start(&test), async move |_| {
                    tx.send(()).unwrap();
                    std::future::pending().await
                }) => panic!("unexpected completion"),
                signal = rx => signal.unwrap(),
            }
        };
        tokio::join!(client, server);
        active.task.await.unwrap();

        let mut wrong = fixture().await;
        wrong.target.fingerprint = active.target.fingerprint;
        let cleanup = Action::Cleanup(9001, TrialTransport::Shadowsocks);
        assert_eq!(
            exchange(&wrong.target, id, cleanup, TrialReport::measure).await,
            Err(Error::HostKey)
        );
        wrong.task.await.unwrap();
        assert_eq!(wrong.logins.load(Ordering::SeqCst), 0);
        for (status, reply, expected) in [
            (None, "clean\n", Err(Error::Cleanup)),
            (Some(47), "occupied\n", Err(Error::CleanupListener)),
            (Some(0), "clean\n", Ok(TrialReport::default())),
            (Some(0), "clean\n", Ok(TrialReport::default())),
        ] {
            let retry = fixture().await;
            let server = async {
                let mut channel = retry.channel.await.unwrap();
                expect(
                    &mut channel,
                    format!("cleanup {} 9001 ss\n", id.simple()).as_bytes(),
                )
                .await;
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Eof)));
                finish(&mut channel, status, reply.as_bytes()).await;
            };
            let client = exchange(&retry.target, id, cleanup, TrialReport::measure);
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result, expected);
            retry.task.await.unwrap();
            assert_eq!(retry.logins.load(Ordering::SeqCst), 1);
        }
    })
    .await
    .unwrap();
}
