use super::*;
use raft::eraftpb::Entry;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{DuplexStream, duplex};

type Cert = CertificateDer<'static>;

pub(in crate::quorum) struct TestPki {
    ca: CertifiedIssuer<'static, KeyPair>,
    leaves: BTreeMap<u64, (Cert, KeyPair)>,
}

const NETWORK: Uuid = Uuid::from_u128(42);

fn member(id: u64) -> Replica {
    Replica::new(NETWORK, id, &[1, 2, 3]).unwrap()
}

fn endpoints() -> (Endpoint, Endpoint) {
    let pki = TestPki::new();
    (
        pki.endpoint(&mut member(1), 1),
        pki.endpoint(&mut member(2), 1),
    )
}

type Link = Channel<DuplexStream>;

async fn pair(one: &Endpoint, two: &Endpoint) -> (Link, Link) {
    let (a, b) = duplex(512 * 1024);
    let (a, b) = tokio::try_join!(one.connect(a, 2, "voter-2.example"), two.accept(b),).unwrap();
    assert_eq!((a.peer(), b.peer()), (2, 1));
    (a, b)
}

fn heartbeat() -> Message {
    Message {
        msg_type: MessageType::MsgHeartbeat.into(),
        from: 1,
        to: 2,
        term: 1,
        ..Message::default()
    }
}

fn append(data: Vec<u8>) -> Message {
    Message {
        msg_type: MessageType::MsgAppend.into(),
        entries: vec![Entry {
            index: 1,
            term: 1,
            data: data.into(),
            ..Entry::default()
        }],
        ..heartbeat()
    }
}

#[test]
fn unsupported_rpc_and_entry_shapes_are_rejected() {
    let (a, _) = endpoints();
    let invalid = |m| assert_eq!(a.scope.validate(&m, 1, 2), Err(Error::Frame));
    for kind in [
        MessageType::MsgHup,
        MessageType::MsgBeat,
        MessageType::MsgPropose,
        MessageType::MsgSnapshot,
        MessageType::MsgSnapStatus,
        MessageType::MsgUnreachable,
        MessageType::MsgCheckQuorum,
        MessageType::MsgTransferLeader,
        MessageType::MsgTimeoutNow,
        MessageType::MsgReadIndex,
        MessageType::MsgReadIndexResp,
    ] {
        invalid(Message {
            msg_type: kind.into(),
            ..heartbeat()
        });
    }
    invalid(Message {
        msg_type: protobuf::EnumOrUnknown::from_i32(321),
        ..heartbeat()
    });
    invalid(Message {
        request_snapshot: 2,
        ..heartbeat()
    });
    invalid(Message {
        snapshot: Some(Default::default()).into(),
        ..heartbeat()
    });
    invalid(Message {
        context: vec![1].into(),
        ..heartbeat()
    });
    invalid(Message {
        term: 0,
        ..heartbeat()
    });
    invalid(Message {
        term: u64::MAX,
        ..heartbeat()
    });
    invalid(Message {
        index: u64::MAX,
        ..append(vec![])
    });
    let mut m = append(vec![]);
    let mut entry = m.entries[0].clone();
    m.entries.push(entry.clone());
    invalid(m);
    for e in [
        Entry {
            index: 2,
            ..entry.clone()
        },
        Entry {
            term: 2,
            ..entry.clone()
        },
        Entry {
            context: vec![7].into(),
            ..entry.clone()
        },
        Entry {
            entry_type: EntryType::EntryConfChange.into(),
            ..entry.clone()
        },
        Entry {
            entry_type: EntryType::EntryConfChangeV2.into(),
            ..entry.clone()
        },
    ] {
        invalid(Message {
            entries: vec![e],
            ..append(vec![])
        });
    }
    entry.mut_unknown_fields().add_varint(77, 123);
    invalid(Message {
        entries: vec![entry],
        ..append(vec![])
    });
    invalid(append(vec![0; MAX_ENTRY_BYTES + 1]));
    invalid(append(
        serde_json::to_vec(&crate::Command {
            network_id: Uuid::from_u128(43),
            expected_version: 0,
            change: crate::Change::Revoke {
                device: Uuid::from_u128(1),
            },
        })
        .unwrap(),
    ));
}

async fn inject(a: &mut Link, bytes: &[u8]) {
    let stream = a.stream.as_mut().unwrap();
    stream.write_u32(bytes.len() as u32).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn forged_ids_duplicate_fields_and_malformed_wire_data_close_the_channel() {
    let (one, two) = endpoints();
    let mut duplicate = heartbeat().write_to_bytes().unwrap();
    duplicate.extend_from_slice(&[0x18, 1]); // from = 1, a second time
    let mut unknown = heartbeat();
    unknown.mut_unknown_fields().add_varint(99, 1);
    for (bytes, problem) in [
        (
            Message {
                from: 3,
                ..heartbeat()
            }
            .write_to_bytes()
            .unwrap(),
            Error::Peer,
        ),
        (
            Message {
                to: 3,
                ..heartbeat()
            }
            .write_to_bytes()
            .unwrap(),
            Error::Peer,
        ),
        (duplicate, Error::Frame),
        (unknown.write_to_bytes().unwrap(), Error::Frame),
        (vec![0xff; 5], Error::Frame),
        (vec![], Error::Frame),
    ] {
        let (mut a, mut b) = pair(&one, &two).await;
        inject(&mut a, &bytes).await;
        assert_eq!(b.recv().await.err(), Some(problem));
        assert!(matches!(b.recv().await, Err(Error::Closed)));
    }
    for len in [1, (MAX_FRAME + 1) as u32] {
        let (mut a, mut b) = pair(&one, &two).await;
        let stream = a.stream.as_mut().unwrap();
        stream.write_u32(len).await.unwrap();
        stream.flush().await.unwrap();
        drop(a);
        let problem = if len == 1 { Error::Io } else { Error::Frame };
        assert_eq!(b.recv().await.err(), Some(problem));
    }
}

#[tokio::test]
async fn only_the_intended_channel_may_send_and_invalid_commits_do_not_reach_raft() {
    let pki = TestPki::new();
    let (mut one, mut two) = (member(1), member(2));
    let client = pki.endpoint(&mut one, 1);
    let server = pki.endpoint(&mut two, 1);
    for m in [
        Message {
            to: 3,
            ..heartbeat()
        },
        Message {
            from: 3,
            ..heartbeat()
        },
    ] {
        let (mut a, _) = pair(&client, &server).await;
        assert_eq!(a.send(&one.envelope(m)).await, Err(Error::Peer));
        assert_eq!(a.send(&one.envelope(heartbeat())).await, Err(Error::Closed));
    }
    let (mut a, mut b) = pair(&client, &server).await;
    a.send(&one.envelope(Message {
        commit: 1,
        ..heartbeat()
    }))
    .await
    .unwrap();
    assert_eq!(
        two.receive(b.recv().await.unwrap()),
        Err(crate::Error::Raft)
    );
    assert_eq!(two.node.raft.term, 0);
    assert_eq!(
        one.enqueue(vec![0; MAX_ENTRY_BYTES + 1]),
        Err(crate::Error::TooLarge)
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_handshake_partial_frame_and_cancellation_drop_the_stream() {
    let (one, two) = endpoints();
    let (_idle, b) = duplex(1024);
    assert!(matches!(two.accept(b).await, Err(Error::Timeout)));
    let (mut a, mut b) = pair(&one, &two).await;
    let stream = a.stream.as_mut().unwrap();
    stream.write_u32(500).await.unwrap();
    stream.write_all(&[1, 2]).await.unwrap();
    stream.flush().await.unwrap();
    assert!(matches!(b.recv().await, Err(Error::Timeout)));
    assert!(matches!(b.recv().await, Err(Error::Closed)));
    let (_a, mut b) = pair(&one, &two).await;
    tokio::select! {
        biased;
        _ = b.recv() => panic!("read completed without a frame"),
        _ = std::future::ready(()) => {}
    }
    assert!(matches!(b.recv().await, Err(Error::Closed)));
}

#[test]
fn roster_requires_exact_ids_distinct_keys_and_a_matching_identity() {
    let pki = TestPki::new();
    let mut node = member(1);
    let pins = pki.pins(&node);
    let root = pki.ca.der().clone();
    let leaf = vec![pins[0].1.clone()];
    let mut configure =
        |pins, chain, key| Endpoint::new(&mut node, 1, root.clone(), pins, chain, key);
    let mut bad = pins.clone();
    bad[1].0 = 1;
    assert!(matches!(
        configure(bad, leaf.clone(), pki.key(1)),
        Err(Error::Identity)
    ));
    let mut bad = pins.clone();
    bad[2].0 = 4;
    assert!(configure(bad, leaf.clone(), pki.key(1)).is_err());
    let mut bad = pins.clone();
    bad[1].1 = bad[2].1.clone();
    assert!(configure(bad, leaf.clone(), pki.key(1)).is_err());
    let mut bad = pins.clone();
    bad[1].1 = issue(&pki.ca, 2, &pki.leaves[&3].1);
    assert!(configure(bad, leaf.clone(), pki.key(1)).is_err());
    let mut bad = pins.clone();
    bad[1].1 = issue(&pki.ca, 2, pki.ca.key());
    assert!(matches!(
        configure(bad, leaf.clone(), pki.key(1)),
        Err(Error::Identity)
    ));
    assert!(configure(pins.clone(), leaf, pki.key(2)).is_err());
    assert!(configure(pins.clone(), vec![pins[1].1.clone()], pki.key(2)).is_err());
    assert!(configure(pins, vec![], pki.key(1)).is_err());
    assert!(node.binding.is_none());
}

#[test]
fn owner_signing_key_cannot_be_a_voter_key() {
    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let pin = key.public_key_raw().try_into().unwrap();
    let mut node =
        Replica::create_signed(dir.path().join("voter"), NETWORK, 1, &[1, 2, 3], pin).unwrap();
    let mut pins = pki.pins(&node);
    pins[1].1 = issue(&pki.ca, 2, &key);
    let leaf = vec![pins[0].1.clone()];
    assert!(matches!(
        Endpoint::new(&mut node, 1, pki.ca.der().clone(), pins, leaf, pki.key(1)),
        Err(Error::Identity)
    ));
    assert!(node.binding.is_none());
}

#[tokio::test]
async fn verifies_name_and_exact_peer_in_addition_to_the_ca() {
    let pki = TestPki::new();
    let client = pki.endpoint(&mut member(1), 1);
    let server = pki.endpoint(&mut member(2), 1);
    for (peer, name) in [(2, "wrong.example"), (3, "voter-2.example")] {
        let (a, b) = duplex(8192);
        let (a, b) = tokio::join!(client.connect(a, peer, name), server.accept(b));
        assert!(matches!(a, Err(Error::Peer)));
        assert!(b.is_err());
    }
    // A valid client certificate from this same CA, outside the roster.
    let mut spare = Replica::new(NETWORK, 4, &[1, 2, 4]).unwrap();
    let alternate = pki.endpoint(&mut spare, 1);
    let (a, b) = duplex(8192);
    let (a, b) = tokio::join!(alternate.connect(a, 2, "voter-2.example"), server.accept(b));
    assert!(a.is_err());
    assert!(matches!(b, Err(Error::Peer)));

    // A pin alone is insufficient if a different CA issued the leaf.
    for id in [1, 2] {
        let mut bad = TestPki::new();
        let other = TestPki::new();
        bad.leaves.insert(id, issue_and_key(&other.ca, id));
        let client = bad.endpoint(&mut member(1), 1);
        let server = bad.endpoint(&mut member(2), 1);
        let (a, b) = duplex(8192);
        let (a, b) = tokio::join!(client.connect(a, 2, "voter-2.example"), server.accept(b));
        assert!(a.is_err() && b.is_err());
    }
}

fn issue_and_key(ca: &CertifiedIssuer<'static, KeyPair>, id: u64) -> (Cert, KeyPair) {
    let key = KeyPair::generate().unwrap();
    (issue(ca, id, &key), key)
}

#[tokio::test]
async fn requires_client_authentication_and_the_exact_protocol() {
    let pki = TestPki::new();
    let client = pki.endpoint(&mut member(1), 1);
    let server = pki.endpoint(&mut member(2), 1);
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.der().clone()).unwrap();
    let mut anonymous = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    anonymous.alpn_protocols = vec![PROTOCOL.to_vec()];
    let mut missing = (**client.client.config()).clone();
    missing.alpn_protocols.clear();
    let mut other = missing.clone();
    other.alpn_protocols = vec![b"waymesh-raft/2".to_vec()];
    for config in [anonymous, missing, other] {
        let (a, b) = duplex(8192);
        let name = ServerName::try_from("voter-2.example").unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let (_, b) = tokio::join!(connector.connect(name, a), server.accept(b));
        assert!(matches!(b, Err(Error::Peer)));
    }
}

#[tokio::test]
async fn binds_the_network_generation_owner_and_every_pinned_voter() {
    let mut pki = TestPki::new();
    let client = pki.endpoint(&mut member(1), 1);
    let foreign = Replica::new(Uuid::from_u128(7), 2, &[1, 2, 3]).unwrap();
    let other_voters = Replica::new(NETWORK, 2, &[1, 2, 4]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let owner = ed25519_dalek::SigningKey::from_bytes(&[8; 32])
        .verifying_key()
        .to_bytes();
    let signed =
        Replica::create_signed(dir.path().join("voter"), NETWORK, 2, &[1, 2, 3], owner).unwrap();
    for (mut node, generation) in [(foreign, 1), (other_voters, 1), (signed, 1), (member(2), 2)] {
        let server = pki.endpoint(&mut node, generation);
        let (a, b) = duplex(8192);
        let (a, b) = tokio::join!(client.connect(a, 2, "voter-2.example"), server.accept(b));
        assert!(a.is_err());
        assert!(matches!(b, Err(Error::Scope)));
    }
    pki.leaves.insert(3, issue_and_key(&pki.ca, 3));
    let server = pki.endpoint(&mut member(2), 1);
    let (a, b) = duplex(8192);
    let (a, b) = tokio::join!(client.connect(a, 2, "voter-2.example"), server.accept(b));
    assert!(a.is_err());
    assert!(matches!(b, Err(Error::Scope)));
}

#[tokio::test]
async fn binding_never_relabels_undrained_messages() {
    let pki = TestPki::new();
    let (mut one, mut two) = (member(1), member(2));
    let configure = |node: &mut Replica, generation| {
        let pins = pki.pins(node);
        Endpoint::new(
            node,
            generation,
            pki.ca.der().clone(),
            pins.clone(),
            vec![pins[1].1.clone()],
            pki.key(2),
        )
    };
    two.receive(one.envelope(heartbeat())).unwrap();
    assert!(matches!(configure(&mut two, 1), Err(Error::Scope)));
    let pending = two.drain().unwrap().messages.pop().unwrap();
    assert!(matches!(pending.route, Route::Local));
    let client = pki.endpoint(&mut one, 1);
    let server = configure(&mut two, 1).unwrap();
    let (mut a, mut b) = pair(&client, &server).await;
    a.send(&one.envelope(heartbeat())).await.unwrap();
    two.receive(b.recv().await.unwrap()).unwrap();
    assert!(matches!(configure(&mut two, 2), Err(Error::Scope)));
    let reply = two.drain().unwrap().messages.pop().unwrap();
    configure(&mut two, 2).unwrap();
    assert!(reply.route == Route::Outbound(server.scope.binding));
}

#[tokio::test]
async fn rotation_fences_old_channels_and_queued_messages_even_after_restart() {
    let mut pki = TestPki::new();
    let (mut one, mut two) = (member(1), member(2));
    let old = pki.endpoint(&mut one, 1);
    let receiver = pki.endpoint(&mut two, 1);
    let (mut a, mut b) = pair(&old, &receiver).await;
    assert_eq!(
        two.receive(one.envelope(heartbeat())),
        Err(crate::Error::Membership)
    );
    a.send(&one.envelope(heartbeat())).await.unwrap();
    let queued = b.recv().await.unwrap();

    pki.leaves.insert(3, issue_and_key(&pki.ca, 3));
    let pins = pki.pins(&two);
    let configure = |node: &mut Replica, epoch| {
        Endpoint::new(
            node,
            epoch,
            pki.ca.der().clone(),
            pins.clone(),
            vec![pins[1].1.clone()],
            pki.key(2),
        )
    };
    assert!(matches!(configure(&mut two, 1), Err(Error::Scope)));
    let receiver = configure(&mut two, 2).unwrap();
    two = two.restart().unwrap();
    assert!(matches!(configure(&mut two, 1), Err(Error::Scope)));
    assert_eq!(two.receive(queued), Err(crate::Error::Membership));
    let sender = pki.endpoint(&mut one, 2);
    assert_eq!(a.send(&one.envelope(heartbeat())).await, Err(Error::Scope));

    let (mut a, mut b) = pair(&sender, &receiver).await;
    a.send(&one.envelope(heartbeat())).await.unwrap();
    two.receive(b.recv().await.unwrap()).unwrap();
    let response = two.drain().unwrap().messages.pop().unwrap();
    b.send(&response).await.unwrap();
    one.receive(a.recv().await.unwrap()).unwrap();
}

fn issue(ca: &CertifiedIssuer<'static, KeyPair>, id: u64, key: &KeyPair) -> Cert {
    let params = CertificateParams::new(vec![format!("voter-{id}.example")]).unwrap();
    params.signed_by(key, ca).unwrap().der().clone()
}

impl TestPki {
    pub(in crate::quorum) fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Ephemeral test root");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let leaves = (1..=5).map(|id| (id, issue_and_key(&ca, id))).collect();
        Self { ca, leaves }
    }

    fn key(&self, id: u64) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.leaves[&id].1.serialize_der()).into()
    }

    fn pins(&self, replica: &Replica) -> Vec<(u64, Cert)> {
        replica
            .voters
            .iter()
            .map(|id| (*id, self.leaves[id].0.clone()))
            .collect()
    }

    pub(in crate::quorum) fn endpoint(&self, replica: &mut Replica, generation: u64) -> Endpoint {
        let id = replica.node.raft.id;
        let pins = self.pins(replica);
        Endpoint::new(
            replica,
            generation,
            self.ca.der().clone(),
            pins,
            vec![self.leaves[&id].0.clone()],
            self.key(id),
        )
        .unwrap()
    }
}
