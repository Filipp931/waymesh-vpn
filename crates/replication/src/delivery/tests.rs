use super::*;
use crate::signed::SignedSnapshot;
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::future::ready;
use tokio::io::{DuplexStream, copy_bidirectional, duplex};

const NETWORK: Uuid = Uuid::from_u128(42);
const NAMES: [&str; 4] = ["owner.test", "mirror.test", "owner.test", "mirror.test"];

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn pin() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

fn stores() -> (tempfile::TempDir, Owner, Mirror) {
    let dir = tempfile::tempdir().unwrap();
    let owner = Owner::create(
        &dir.path().join("backup"),
        &dir.path().join("checkpoint"),
        NETWORK,
        pin(),
    )
    .unwrap();
    (dir, owner, Mirror::new(NETWORK, pin()).unwrap())
}

struct Pki {
    root: Cert,
    leaves: [(Cert, KeyPair); 4],
}

impl Pki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let leaves = NAMES.map(|name| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let cert = CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &ca)
                .unwrap();
            (cert.der().clone(), key)
        });
        Self {
            root: ca.der().clone(),
            leaves,
        }
    }

    fn credentials(&self, local: usize, peer: usize) -> Credentials {
        Credentials {
            network: NETWORK,
            owner_key: pin(),
            generation: 1,
            root: self.root.clone(),
            chain: vec![self.leaves[local].0.clone()],
            key: PrivatePkcs8KeyDer::from(self.leaves[local].1.serialize_der()).into(),
            peer: self.leaves[peer].0.clone(),
            peer_name: ServerName::try_from(NAMES[peer]).unwrap(),
        }
    }

    fn endpoints(&self) -> (Sender, Receiver) {
        (
            Sender::new(self.credentials(0, 1)).unwrap(),
            Receiver::new(self.credentials(1, 0)).unwrap(),
        )
    }
}

fn direct(
    stream: DuplexStream,
) -> impl FnMut(Route) -> std::future::Ready<io::Result<DuplexStream>> {
    let mut stream = Some(stream);
    move |route| {
        assert_eq!(route, Route::Direct);
        ready(Ok(stream.take().unwrap()))
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_tcp_catches_up_and_receipt_does_not_activate_the_mirror() {
    use crate::signed::MAX_CIPHERTEXT_BYTES;
    use tokio::net::{TcpListener, TcpStream};
    let pki = Pki::new();
    let (sender, receiver) = pki.endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    let first = owner.publish(Head::GENESIS, vec![1], &key()).unwrap();
    let last = owner
        .publish(Head::of(&first), vec![2; MAX_CIPHERTEXT_BYTES], &key())
        .unwrap();
    let head = Head::of(&last);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sent, received) = tokio::join!(
        sender.deliver(&mut owner, |route| {
            assert_eq!(route, Route::Direct);
            TcpStream::connect(addr)
        }),
        async {
            let (stream, _) = timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
            receiver.receive(&mut mirror, stream).await
        }
    );
    let receipt = sent.unwrap();
    assert_eq!(receipt.network, NETWORK);
    assert_eq!(
        receipt.mirror,
        <[u8; 32]>::from(Sha256::digest(&pki.leaves[1].0))
    );
    assert_eq!(receipt.route, Route::Direct);
    assert_eq!(receipt.head, head);
    assert_eq!(received, Ok(head));
    assert_eq!(mirror.latest(), Some(&last));
    assert!(!mirror.is_ready(head));
    mirror.mark_applied(head).unwrap();
    assert!(!mirror.is_ready(head));
    mirror.mark_verified(head).unwrap();
    assert!(mirror.is_ready(head));
}

// Read the sender's request on an authenticated test mirror. Tests control
// the reply to separate lost acknowledgements from invalid ones.
async fn intercept(
    receiver: &Receiver,
    stream: DuplexStream,
) -> (tokio_rustls::server::TlsStream<DuplexStream>, Vec<u8>, Head) {
    let mut tls = receiver.tls.accept(stream).await.unwrap();
    receiver.binding.authenticate(tls.get_ref().1).unwrap();
    tls.write_all(&receiver.binding.tag).await.unwrap();
    tls.flush().await.unwrap();
    assert_eq!(response(&mut tls).await.unwrap(), receiver.binding.tag);
    let len = tls.read_u32().await.unwrap() as usize;
    assert!(len <= MAX_RECORD_BYTES);
    let mut bytes = vec![0; len];
    tls.read_exact(&mut bytes).await.unwrap();
    let version = tls.read_u64().await.unwrap();
    let hash = response(&mut tls).await.unwrap();
    (tls, bytes, Head { version, hash })
}

#[tokio::test]
async fn lost_receipt_retries_the_exact_snapshot_through_an_opaque_relay() {
    let (sender, receiver) = Pki::new().endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    let record = owner.publish(Head::GENESIS, vec![3; 4096], &key()).unwrap();
    let head = Head::of(&record);
    let (first, failed) = duplex(1024);
    let (second, mut entry) = duplex(1024);
    let (mut exit, target) = duplex(1024);
    let mut paths = [(Route::Direct, first), (Route::Relayed, second)].into_iter();
    let (sent, received, copied) = tokio::join!(
        sender.deliver(&mut owner, |route| {
            let (expected, stream) = paths.next().unwrap();
            assert_eq!(route, expected);
            ready(Ok(stream))
        }),
        async {
            let (tls, bytes, trusted) = intercept(&receiver, failed).await;
            assert_eq!(mirror.catch_up(&bytes, trusted), Ok(head));
            drop(tls);
            receiver.receive(&mut mirror, target).await
        },
        copy_bidirectional(&mut entry, &mut exit)
    );
    let (outbound, inbound) = copied.unwrap();
    assert!(outbound > record.to_bytes().len() as u64 && inbound > 72);
    assert_eq!(received, Ok(head));
    assert_eq!(sent.unwrap().route, Route::Relayed);
    assert_eq!(mirror.latest(), Some(&record));
    assert!(!mirror.is_ready(head));
}

#[tokio::test(start_paused = true)]
async fn timeouts_bound_dial_handshake_and_stalled_authenticated_request() {
    let (sender, receiver) = Pki::new().endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    let mut routes = vec![];
    let result = sender
        .deliver(&mut owner, |route| {
            routes.push(route);
            std::future::pending::<io::Result<DuplexStream>>()
        })
        .await;
    assert_eq!(routes, [Route::Direct, Route::Relayed]);
    assert_eq!(result, Err(Error::Timeout));
    let (_idle, b) = duplex(1024);
    assert_eq!(receiver.receive(&mut mirror, b).await, Err(Error::Timeout));

    let record = owner.publish(Head::GENESIS, vec![1], &key()).unwrap();
    let head = mirror.receive(&record.to_bytes()).unwrap();
    mirror.confirm_current(head).unwrap();
    mirror.mark_applied(head).unwrap();
    mirror.mark_verified(head).unwrap();
    let (a, b) = duplex(4096);
    let (tls, result) = tokio::join!(
        sender.tls.connect(sender.name.clone(), a),
        receiver.receive(&mut mirror, b)
    );
    assert!(tls.is_ok());
    assert_eq!(result, Err(Error::Timeout));
    assert!(mirror.is_ready(head));

    let (a, b) = duplex(4096);
    let (sent, received) = tokio::join!(
        sender.deliver(&mut owner, direct(a)),
        receiver.receive(&mut mirror, b)
    );
    assert_eq!(sent.unwrap().head, head);
    assert_eq!(received, Ok(head));
    assert!(mirror.is_ready(head));
}

#[tokio::test]
async fn local_denial_stops_dialing_and_a_network_retry_keeps_the_same_pin() {
    let pki = Pki::new();
    let (sender, _) = pki.endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    owner.publish(Head::GENESIS, vec![1], &key()).unwrap();
    let denied = sender
        .deliver(&mut owner, |route| {
            assert_eq!(route, Route::Direct);
            ready(Err::<DuplexStream, _>(
                io::ErrorKind::PermissionDenied.into(),
            ))
        })
        .await;
    assert_eq!(denied, Err(Error::Path));

    let other = Receiver::new(pki.credentials(3, 0)).unwrap();
    let (a, b) = duplex(8192);
    let mut relay = Some(a);
    let mut routes = vec![];
    let (sent, received) = tokio::join!(
        sender.deliver(&mut owner, |route| {
            routes.push(route);
            ready(match route {
                Route::Direct => Err(io::ErrorKind::ConnectionRefused.into()),
                Route::Relayed => Ok(relay.take().unwrap()),
            })
        }),
        other.receive(&mut mirror, b)
    );
    assert_eq!(routes, [Route::Direct, Route::Relayed]);
    assert_eq!(sent, Err(Error::Peer));
    assert!(received.is_err());
    assert_eq!(mirror.head(), Head::GENESIS);
}

#[tokio::test]
async fn rejects_other_leaves_with_the_same_ca_and_names_and_wrong_trust_roots() {
    let pki = Pki::new();
    let (_dir, mut owner, mut mirror) = stores();
    owner.publish(Head::GENESIS, vec![1], &key()).unwrap();
    for (client, server) in [(0, 3), (2, 1)] {
        let sender = Sender::new(pki.credentials(client, 1)).unwrap();
        let receiver = Receiver::new(pki.credentials(server, 0)).unwrap();
        let (a, b) = duplex(8192);
        let (sent, received) = tokio::join!(
            sender.deliver(&mut owner, direct(a)),
            receiver.receive(&mut mirror, b)
        );
        assert!(sent.is_err() && received.is_err());
        if client == 2 {
            assert_eq!(received, Err(Error::Peer));
            assert_eq!(sent, Err(Error::Rejected));
        } else {
            assert_eq!(sent, Err(Error::Peer));
        }
    }
    let mut bad = pki.credentials(0, 1);
    bad.root = Pki::new().root;
    let sender = Sender::new(bad).unwrap();
    let receiver = Receiver::new(pki.credentials(1, 0)).unwrap();
    let (a, b) = duplex(8192);
    let (sent, received) = tokio::join!(
        sender.deliver(&mut owner, direct(a)),
        receiver.receive(&mut mirror, b)
    );
    assert_eq!(sent, Err(Error::Peer));
    assert!(received.is_err());
    assert_eq!(mirror.head(), Head::GENESIS);
}

#[tokio::test]
async fn requires_matching_names_role_keys_protocol_and_scope() {
    let pki = Pki::new();
    let mut bad = pki.credentials(0, 1);
    bad.peer_name = ServerName::try_from("other.test").unwrap();
    assert!(matches!(Sender::new(bad), Err(Error::Identity)));
    let mut bad = pki.credentials(1, 0);
    bad.peer_name = ServerName::try_from("other.test").unwrap();
    assert!(matches!(Receiver::new(bad), Err(Error::Identity)));
    assert!(matches!(
        Sender::new(pki.credentials(0, 0)),
        Err(Error::Identity)
    ));
    for (_, tls_key) in pki.leaves.iter().take(2) {
        let mut bad = pki.credentials(0, 1);
        bad.owner_key = tls_key.public_key_raw().try_into().unwrap();
        assert!(matches!(Sender::new(bad), Err(Error::Identity)));
    }

    let (sender, receiver) = pki.endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    let (a, b) = duplex(8192);
    let mut client = (**sender.tls.config()).clone();
    client.alpn_protocols = vec![b"waymesh-raft/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client));
    let (_, received) = tokio::join!(
        connector.connect(sender.name.clone(), a),
        receiver.receive(&mut mirror, b)
    );
    assert_eq!(received, Err(Error::Peer));
    let mut bad = pki.credentials(1, 0);
    bad.generation += 1;
    let rotated = Receiver::new(bad).unwrap();
    let (a, b) = duplex(8192);
    let (sent, _) = tokio::join!(
        sender.deliver(&mut owner, direct(a)),
        rotated.receive(&mut mirror, b)
    );
    assert_eq!(sent, Err(Error::Scope));
    let mut other = Mirror::new(Uuid::from_u128(7), pin()).unwrap();
    assert_eq!(
        receiver.receive(&mut other, duplex(32).0).await,
        Err(Error::Scope)
    );
    let mut bad = pki.credentials(0, 1);
    bad.owner_key = SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes();
    let sender = Sender::new(bad).unwrap();
    assert_eq!(
        sender.deliver(&mut owner, direct(duplex(32).0)).await,
        Err(Error::Scope)
    );
}

#[tokio::test]
async fn rejects_wrong_mirror_version_digest_and_outdated_acknowledgements() {
    let (sender, receiver) = Pki::new().endpoints();
    let (dir, mut owner, mut mirror) = stores();
    let (a, b) = duplex(8192);
    let (sent, _) = tokio::join!(
        sender.deliver(&mut owner, direct(a)),
        receiver.receive(&mut mirror, b)
    );
    assert_eq!(sent, Err(Error::Empty));
    let mut writer = Owner::reopen(
        &dir.path().join("backup"),
        &dir.path().join("checkpoint"),
        NETWORK,
        pin(),
    )
    .unwrap();
    owner.publish(Head::GENESIS, vec![1], &key()).unwrap();
    for offset in [Some(0), Some(39), Some(71), None] {
        let (a, b) = duplex(8192);
        let (sent, _) = tokio::join!(sender.deliver(&mut owner, direct(a)), async {
            let (mut tls, _, head) = intercept(&receiver, b).await;
            let mut receipt = receiver.binding.receipt(head);
            if let Some(i) = offset {
                receipt[i] ^= 1;
            } else {
                writer.publish(head, vec![2], &key()).unwrap();
            }
            tls.write_all(&receipt).await.unwrap();
            tls.flush().await.unwrap();
        });
        assert_eq!(
            sent,
            Err(if offset.is_some() {
                Error::Frame
            } else {
                Error::Changed
            })
        );
    }
}

#[tokio::test]
async fn authenticated_requests_still_require_a_bounded_signed_record_and_exact_head() {
    let (sender, receiver) = Pki::new().endpoints();
    let (_dir, mut owner, mut mirror) = stores();
    let record = owner.publish(Head::GENESIS, vec![5], &key()).unwrap();
    let head = Head::of(&record);
    let mut forged = record.to_bytes();
    *forged.last_mut().unwrap() ^= 1;
    let other = SignedSnapshot::sign(Uuid::from_u128(7), 0, [0; 32], vec![1], &key()).unwrap();
    for (bytes, trusted, error) in [
        (vec![], head, Error::Frame),
        (vec![0; MAX_RECORD_BYTES + 1], head, Error::Frame),
        (forged, head, Error::Record(crate::Error::Signature)),
        (
            other.to_bytes(),
            Head::of(&other),
            Error::Record(crate::Error::WrongNetwork),
        ),
        (
            record.to_bytes(),
            Head { version: 2, ..head },
            Error::Record(crate::Error::Conflict),
        ),
        (
            record.to_bytes(),
            Head {
                hash: [9; 32],
                ..head
            },
            Error::Record(crate::Error::Conflict),
        ),
    ] {
        let (a, b) = duplex(8192);
        let (_, received) = tokio::join!(
            async {
                let mut tls = sender.tls.connect(sender.name.clone(), a).await.unwrap();
                assert_eq!(response(&mut tls).await.unwrap(), sender.binding.tag);
                tls.write_all(&sender.binding.tag).await.unwrap();
                tls.write_u32(bytes.len() as u32).await.unwrap();
                if (1..=MAX_RECORD_BYTES).contains(&bytes.len()) {
                    tls.write_all(&bytes).await.unwrap();
                    tls.write_u64(trusted.version).await.unwrap();
                    tls.write_all(&trusted.hash).await.unwrap();
                }
                tls.flush().await.unwrap();
            },
            receiver.receive(&mut mirror, b)
        );
        assert_eq!(received, Err(error));
        assert_eq!(mirror.head(), Head::GENESIS);
    }
}
