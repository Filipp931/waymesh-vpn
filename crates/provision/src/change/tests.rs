use super::*;
use crate::Credential;
use crate::tests::{binary, configuration, ssh_address};
use russh::{
    Channel, ChannelId,
    keys::{Algorithm, HashAlg, PrivateKey},
    server::{self, Auth, Session},
};
use std::sync::Arc;
use tokio::net::TcpListener;
use waymesh_link::{Endpoint, Method};

#[test]
fn accepts_all_methods_and_keeps_both_keys_out_of_commands_and_headers() {
    let image = binary();
    let old = configuration(9001);
    for method in Method::ALL {
        let endpoint =
            Endpoint::generate_with_method(std::net::Ipv4Addr::LOCALHOST, 9001, method).unwrap();
        let replacement = endpoint.config_json().unwrap();
        let change = Change {
            installation_id: Uuid::new_v4(),
            change_id: Uuid::new_v4(),
            previous: &old,
            replacement: &replacement,
            binary: &image,
        };
        let request = change.request(ssh_address(22), false).unwrap();
        assert!(
            request.binary.is_empty() && request.config == replacement.expose_secret().as_bytes()
        );
        let command = ssh::command(Script::Change);
        assert!(!command.contains(&change.change_id.simple().to_string()));
        assert!(!command.contains(endpoint.key.expose_secret()));
        assert!(!request.header.contains(endpoint.key.expose_secret()));
        assert!(!request.header.contains(old.expose_secret()));
        assert!(change.request(ssh_address(9001), false).is_err());
    }
}

#[test]
fn vless_bearer_uuid_never_becomes_public_transaction_metadata() {
    let old = configuration(9001);
    let new = crate::tests::vless_config(9001);
    let server = waymesh_engine::ServerConfig::from_json(new.expose_secret().as_bytes()).unwrap();
    let image = binary();
    let change = Change {
        installation_id: Uuid::new_v4(),
        change_id: server.uuid,
        previous: &old,
        replacement: &new,
        binary: &image,
    };
    assert!(change.request(ssh_address(22), false).is_err());
    assert!(change.request(ssh_address(22), true).is_err());
}

#[test]
fn entry_listener_can_change_only_with_the_same_exit_and_distinct_key() {
    let a = std::net::Ipv4Addr::new(100, 63, 0, 1);
    let b = std::net::Ipv4Addr::new(100, 128, 0, 1);
    let image = binary();
    let entry = Endpoint::generate(a, 9001).unwrap();
    let next = Endpoint::generate(a, 9002).unwrap();
    let exit = Endpoint::generate(b, 9003).unwrap();
    let other = Endpoint::generate(b, 9003).unwrap();
    let current = entry.entry_config_json(&exit).unwrap();
    let replacement = next.entry_config_json(&exit).unwrap();
    let change = Change {
        installation_id: Uuid::new_v4(),
        change_id: Uuid::new_v4(),
        previous: &current,
        replacement: &replacement,
        binary: &image,
    };
    let request = change.request(ssh_address(22), false).unwrap();
    assert!(request.config == replacement.expose_secret().as_bytes());
    assert!(!request.header.contains(exit.key.expose_secret()));
    for invalid in [
        next.entry_config_json(&other).unwrap(),
        next.config_json().unwrap(),
        next.exit_config_json(b).unwrap(),
        crate::tests::vless_config(9002),
        current.clone(),
        "invalid".into(),
    ] {
        let rejected = Change {
            replacement: &invalid,
            ..change
        };
        assert!(rejected.request(ssh_address(22), false).is_err());
    }
    assert!(change.request((b, 22).into(), false).is_err());
}

#[derive(Clone, Copy)]
enum Reply {
    Apply,
    Stop,
    Refuse,
    LostStatus,
    Reconcile,
}

struct Peer {
    id: Uuid,
    reply: Reply,
    header: Zeroizing<String>,
    expected: Zeroizing<Vec<u8>>,
    received: Zeroizing<Vec<u8>>,
}

impl server::Handler for Peer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        assert!(user == "root" && password == self.id.to_string());
        Ok(Auth::Accept)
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
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        assert!(command == ssh::command(Script::Change).as_bytes());
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received.extend_from_slice(data);
        if self.received.as_slice() == self.header.as_bytes() {
            match self.reply {
                Reply::Refuse => {
                    session.data(channel, b"refused\n".as_slice())?;
                    session.exit_status_request(channel, 43)?;
                    session.eof(channel)?;
                    return session.close(channel);
                }
                Reply::Reconcile => {}
                _ => {
                    session.data(channel, b"up".as_slice())?;
                    session.data(channel, b"load\n".as_slice())?;
                }
            }
        } else if self.received == self.expected {
            session.data(channel, b"tri".as_slice())?;
            session.data(channel, b"al\n".as_slice())?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let decision = match self.reply {
            Reply::Stop => b"stop\n".as_slice(),
            Reply::Apply | Reply::LostStatus => b"commit\n".as_slice(),
            Reply::Reconcile => &[],
            Reply::Refuse => unreachable!(),
        };
        self.expected.extend_from_slice(decision);
        assert!(self.expected == self.received);
        if matches!(self.reply, Reply::Stop) {
            session.data(channel, b"reverted\n".as_slice())?;
        } else {
            session.data(channel, b"committed\n".as_slice())?;
        }
        if !matches!(self.reply, Reply::LostStatus) {
            session.exit_status_request(channel, 0)?;
        }
        session.eof(channel)?;
        session.close(channel)
    }
}

#[tokio::test]
async fn pinned_ssh_probes_only_after_startup_and_never_accepts_a_missing_status() {
    let image = binary();
    let old = configuration(9001);
    let new = configuration(9001);
    let change = Change {
        installation_id: Uuid::new_v4(),
        change_id: Uuid::new_v4(),
        previous: &old,
        replacement: &new,
        binary: &image,
    };
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let fingerprint = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let mut config = server::Config::default();
    config.keys.push(host);
    config.auth_rejection_time = Duration::ZERO;
    let config = Arc::new(config);
    for (reply, outcome) in [
        (Reply::Apply, Ok(Outcome::Committed)),
        (Reply::Stop, Ok(Outcome::Reverted)),
        (Reply::Refuse, Ok(Outcome::Unchanged(Error::Port))),
        (Reply::LostStatus, Err(Error::Remote)),
        (Reply::Reconcile, Ok(Outcome::Committed)),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            address: listener.local_addr().unwrap(),
            fingerprint: fingerprint.clone(),
            credential: Credential::Password(change.change_id.to_string().into()),
        };
        let request = change
            .request(ssh_address(22), matches!(reply, Reply::Reconcile))
            .unwrap();
        let peer = Peer {
            id: change.change_id,
            reply,
            header: request.header.clone(),
            expected: Zeroizing::new([request.header.as_bytes(), request.config].concat()),
            received: Zeroizing::default(),
        };
        let server = config.clone();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = server::run_stream(server, socket, peer)
                .await
                .unwrap()
                .await;
        });
        let session = ssh::authenticate(&target).await.unwrap();
        let mut probed = false;
        let actual = transact(session, request, || {
            probed = true;
            async { !matches!(reply, Reply::Stop) }
        })
        .await;
        assert_eq!(actual, outcome);
        assert_eq!(probed, !matches!(reply, Reply::Refuse | Reply::Reconcile));
        task.await.unwrap();
    }
}
