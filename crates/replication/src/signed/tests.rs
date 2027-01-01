use super::*;
use crate::{Change, Checkpoint, Command, ExternalFence, PrimaryGroup, Writer, quorum::Replica};
use protobuf::Message as _;
use raft::eraftpb::{Entry, HardState};
use rusqlite::{Connection, params};
use std::collections::VecDeque;
use std::path::Path;

const NETWORK: Uuid = Uuid::from_u128(42);
const VOTERS: &[u64] = &[1, 2, 3];
const GENESIS: [u8; 32] = [0; 32];

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn pin() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

fn other() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn record(prior: Option<&SignedSnapshot>, value: u8) -> SignedSnapshot {
    let (version, hash) = prior.map_or((0, GENESIS), |p| {
        (p.expected_version() + 1, p.record_hash())
    });
    SignedSnapshot::sign(NETWORK, version, hash, vec![value; 12], &key()).unwrap()
}

fn command() -> Command {
    Command {
        network_id: NETWORK,
        expected_version: 0,
        change: Change::Revoke {
            device: Uuid::from_u128(77),
        },
    }
}

fn primary() -> PrimaryGroup {
    PrimaryGroup::new_signed(NETWORK, 1, Some(2), pin()).unwrap()
}

#[test]
fn owner_message_and_hash_match_the_published_binary_layout() {
    let first = record(None, 1);
    let mut wire = b"waymesh/network-snapshot/v1\0".to_vec();
    wire.extend_from_slice(NETWORK.as_bytes());
    wire.extend_from_slice(&1_u64.to_be_bytes());
    wire.extend_from_slice(&Sha256::digest(first.to_bytes()));
    wire.extend_from_slice(&[42; 12]);
    let signature = key().sign(&wire);
    wire.extend_from_slice(&signature.to_bytes());
    let record = record(Some(&first), 42);
    assert_eq!(record.to_bytes(), wire);
    assert_eq!(
        record.record_hash(),
        <[u8; 32]>::from(Sha256::digest(&wire))
    );
    assert_eq!(
        SignedSnapshot::from_bytes(NETWORK, pin(), &wire),
        Ok(record)
    );
}

#[test]
fn wire_format_is_bounded_and_authenticates_every_field() {
    let decode = |bytes: &[u8]| SignedSnapshot::from_bytes(NETWORK, pin(), bytes);
    let first = record(None, 1);
    let next = record(Some(&first), 2);
    let bytes = next.to_bytes();
    assert_eq!(decode(&bytes), Ok(next.clone()));
    assert_eq!(next.previous_hash(), first.record_hash());
    assert_eq!(next.ciphertext(), &[2; 12]);
    for offset in [
        0,
        DOMAIN.len(),
        DOMAIN.len() + 16,
        HEADER_BYTES - 1,
        HEADER_BYTES,
        bytes.len() - 1,
    ] {
        let mut tampered = bytes.clone();
        tampered[offset] ^= 1;
        assert!(decode(&tampered).is_err());
    }
    for end in [
        0,
        HEADER_BYTES - 1,
        HEADER_BYTES + SIGNATURE_BYTES,
        bytes.len() - 1,
    ] {
        assert!(decode(&bytes[..end]).is_err());
    }
    let mut extended = bytes;
    extended.push(0);
    assert_eq!(decode(&extended), Err(Error::Signature));
    let sign = |version, parent, len| {
        SignedSnapshot::sign(NETWORK, version, parent, vec![42; len], &key())
    };
    assert_eq!(sign(0, GENESIS, 0), Err(Error::Encoding));
    assert_eq!(sign(0, [1; 32], 1), Err(Error::Encoding));
    assert_eq!(sign(1, GENESIS, 1), Err(Error::Encoding));
    assert_eq!(sign(u64::MAX, [1; 32], 1), Err(Error::Exhausted));
    assert_eq!(
        sign(0, GENESIS, MAX_CIPHERTEXT_BYTES + 1),
        Err(Error::TooLarge)
    );
    let limit = sign(0, GENESIS, MAX_CIPHERTEXT_BYTES).unwrap();
    let mut bytes = limit.to_bytes();
    assert_eq!(decode(&bytes), Ok(limit));
    bytes.push(0);
    assert_eq!(decode(&bytes), Err(Error::TooLarge));
}

#[test]
fn only_the_owner_can_advance_the_exact_head_within_the_right_network() {
    assert!(matches!(
        PrimaryGroup::new_signed(NETWORK, 1, None, [0; 32]),
        Err(Error::Signature)
    ));
    let mut group = primary();
    let writer = group.writer();
    let first = record(None, 1);
    let fork = record(None, 2);
    let wrong = SignedSnapshot::sign(NETWORK, 0, GENESIS, vec![1], &other()).unwrap();
    let foreign = SignedSnapshot::sign(Uuid::from_u128(2), 0, GENESIS, vec![1], &key()).unwrap();
    assert_eq!(group.apply(writer, command()), Err(Error::Mode));
    assert_eq!(group.apply_signed(writer, wrong), Err(Error::Signature));
    assert_eq!(
        group.apply_signed(writer, foreign),
        Err(Error::WrongNetwork)
    );
    assert_eq!(group.apply_signed(writer, first.clone()), Ok(1));
    let saved = group.checkpoint().unwrap();
    let next = record(Some(&first), 3);
    for invalid in [first, record(Some(&fork), 3), record(Some(&next), 4)] {
        assert_eq!(group.apply_signed(writer, invalid), Err(Error::Conflict));
        assert_eq!(group.checkpoint().unwrap(), saved);
    }
    assert_eq!(group.apply_signed(writer, next), Ok(2));
    let mut plain = PrimaryGroup::new(NETWORK, 1, None).unwrap();
    assert_eq!(plain.apply_signed(writer, fork), Err(Error::Mode));
    assert!(
        plain
            .install_snapshot(group.checkpoint().unwrap(), &group.snapshot().unwrap())
            .is_err()
    );
}

#[test]
fn primary_recovery_repins_even_empty_images_and_rechecks_signed_bytes() {
    let mut group = primary();
    let other_pin = other().verifying_key().to_bytes();
    let empty = group.snapshot().unwrap();
    for version in 0..=2 {
        let image = group.snapshot().unwrap();
        let trusted = group.checkpoint().unwrap();
        assert_eq!(trusted.version, version);
        assert!(PrimaryGroup::recover(NETWORK, trusted, &image).is_err());
        assert!(PrimaryGroup::recover_signed(NETWORK, other_pin, trusted, &image).is_err());
        let restored = PrimaryGroup::recover_signed(NETWORK, pin(), trusted, &image).unwrap();
        assert_eq!(restored.configuration(), group.configuration());
        if version > 0 {
            assert!(PrimaryGroup::recover_signed(NETWORK, pin(), trusted, &empty).is_err());
            // Even a recalculated checksum cannot make a bad signature valid.
            let mut damaged = image;
            *damaged.last_mut().unwrap() ^= 1;
            let mut value = serde_json::to_value(trusted).unwrap();
            value["digest"] = serde_json::json!(Sha256::digest(&damaged).as_slice());
            let forged: Checkpoint = serde_json::from_value(value).unwrap();
            assert!(matches!(
                PrimaryGroup::recover_signed(NETWORK, pin(), forged, &damaged),
                Err(Error::Signature)
            ));
        }
        let next = record(group.configuration().signed_snapshot(), 1);
        group.apply_signed(group.writer(), next).unwrap();
    }
}

#[test]
fn standby_requires_direct_successors_and_a_fenced_epoch_change() {
    let mut copy = primary();
    let mut source = primary();
    let mut fork = primary();
    let initial = source.checkpoint().unwrap();
    let first = record(None, 1);
    let old = source.writer();
    source.apply_signed(old, first.clone()).unwrap();
    let saved = (source.checkpoint().unwrap(), source.snapshot().unwrap());
    let fence = |last_commit| ExternalFence {
        disabled: old,
        last_commit,
    };
    assert_eq!(
        source.replace_primary(2, fence(initial)),
        Err(Error::FenceMismatch)
    );
    let current = source.replace_primary(2, fence(saved.0)).unwrap();
    assert_eq!(current, Writer { node: 2, epoch: 2 });
    assert_eq!(source.configuration().version(), 1);
    assert_ne!(source.checkpoint().unwrap(), saved.0);
    let after_fence = (source.checkpoint().unwrap(), source.snapshot().unwrap());
    let second = record(Some(&first), 2);
    assert_eq!(
        source.apply_signed(old, second.clone()),
        Err(Error::WrongWriter)
    );
    assert_eq!(source.apply_signed(current, second), Ok(2));
    let install = |copy: &mut PrimaryGroup, source: &PrimaryGroup| {
        copy.install_snapshot(source.checkpoint().unwrap(), &source.snapshot().unwrap())
    };
    assert_eq!(install(&mut copy, &source), Err(Error::Rollback));
    copy.install_snapshot(saved.0, &saved.1).unwrap();
    let other = record(None, 9);
    fork.apply_signed(old, other.clone()).unwrap();
    assert_eq!(install(&mut copy, &fork), Err(Error::Rollback));
    fork.apply_signed(old, record(Some(&other), 2)).unwrap();
    assert_eq!(install(&mut copy, &fork), Err(Error::Rollback));
    copy.install_snapshot(after_fence.0, &after_fence.1)
        .unwrap();
    assert_eq!(
        copy.install_snapshot(saved.0, &saved.1),
        Err(Error::Rollback)
    );
    install(&mut copy, &source).unwrap();
    install(&mut copy, &source).unwrap();
    assert_eq!(copy.checkpoint().unwrap(), source.checkpoint().unwrap());
}

#[test]
fn journal_mode_and_owner_are_fixed_at_creation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signed");
    let wrong = other().verifying_key().to_bytes();
    let member = Replica::create_signed(&path, NETWORK, 1, VOTERS, pin()).unwrap();
    let trusted = member.checkpoint().unwrap();
    drop(member);
    assert!(matches!(
        Replica::reopen(&path, NETWORK, 1, VOTERS, trusted),
        Err(Error::Membership)
    ));
    assert!(matches!(
        Replica::reopen_signed(&path, NETWORK, 1, VOTERS, wrong, trusted),
        Err(Error::Membership)
    ));
    let restored = Replica::reopen_signed(&path, NETWORK, 1, VOTERS, pin(), trusted).unwrap();
    assert_eq!(restored.configuration().owner_key(), Some(pin()));
    let plain = dir.path().join("public");
    let member = Replica::create(&plain, NETWORK, 1, VOTERS).unwrap();
    let checkpoint = member.checkpoint().unwrap();
    drop(member);
    assert!(matches!(
        Replica::reopen_signed(&plain, NETWORK, 1, VOTERS, pin(), checkpoint),
        Err(Error::Membership)
    ));
}

// Only the first voter ticks. Deliver every message before the next tick.
fn pump(nodes: &mut [Replica; 3]) -> Vec<crate::quorum::Applied> {
    let mut queue = VecDeque::new();
    let mut outcomes = Vec::new();
    let mut target = 0;
    for _ in 0..1000 {
        let events = nodes[target].drain().unwrap();
        if target == 0 {
            outcomes.extend(events.applied);
        }
        queue.extend(events.messages);
        let Some(envelope) = queue.pop_front() else {
            return outcomes;
        };
        target = envelope.to() as usize - 1;
        nodes[target].receive(envelope).unwrap();
    }
    panic!("message exchange did not settle");
}

#[test]
fn voters_recheck_racing_proposals_at_commit_and_replay_only_the_winner() {
    let dir = tempfile::tempdir().unwrap();
    let path = |id: u64| dir.path().join(id.to_string());
    let mut nodes =
        [1, 2, 3].map(|id| Replica::create_signed(path(id), NETWORK, id, VOTERS, pin()).unwrap());
    for _ in 0..20 {
        nodes[0].tick();
        pump(&mut nodes);
    }
    assert!(nodes[0].is_leader());
    assert_eq!(nodes[0].propose(command()), Err(Error::Mode));
    let wrong = SignedSnapshot::sign(NETWORK, 0, GENESIS, vec![1], &other()).unwrap();
    assert_eq!(nodes[0].propose_signed(wrong), Err(Error::Signature));
    let first = record(None, 1);
    let next = SignedSnapshot::sign(
        NETWORK,
        1,
        first.record_hash(),
        vec![3; MAX_CIPHERTEXT_BYTES],
        &key(),
    )
    .unwrap();
    let winner = nodes[0].propose_signed(first.clone()).unwrap();
    let loser = nodes[0].propose_signed(record(None, 2)).unwrap();
    assert_eq!(nodes[0].configuration().version(), 0);
    let applied = pump(&mut nodes);
    assert_eq!(applied.len(), 2);
    assert_eq!((applied[0].proposal, applied[0].result), (winner, Ok(1)));
    assert_eq!(
        (applied[1].proposal, applied[1].result),
        (loser, Err(Error::Conflict))
    );
    assert_eq!(nodes[0].propose_signed(first), Err(Error::Conflict));
    nodes[0].propose_signed(next.clone()).unwrap();
    pump(&mut nodes);
    for (id, member) in VOTERS.iter().copied().zip(nodes) {
        let member = member.restart().unwrap();
        assert_eq!(member.configuration().signed_snapshot(), Some(&next));
        let trusted = member.checkpoint().unwrap();
        drop(member);
        let mut restored =
            Replica::reopen_signed(path(id), NETWORK, id, VOTERS, pin(), trusted).unwrap();
        assert_eq!(restored.configuration().signed_snapshot(), Some(&next));
        assert_eq!(restored.configuration().version(), 2);
        assert!(restored.drain().unwrap().applied.is_empty());
    }
}

// Simulate a syntactically valid unwitnessed batch after the journal header.
fn append_batch(path: &Path, commit: u64, records: Vec<Vec<u8>>) {
    let db = Connection::open(path).unwrap();
    let previous: [u8; 32] = db
        .query_row("SELECT digest FROM batches WHERE seq = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    let mut body = Vec::new();
    HardState {
        term: 1,
        commit,
        ..Default::default()
    }
    .write_length_delimited_to_vec(&mut body)
    .unwrap();
    for (index, data) in records.into_iter().enumerate() {
        Entry {
            index: index as u64 + 1,
            term: 1,
            data: data.into(),
            ..Default::default()
        }
        .write_length_delimited_to_vec(&mut body)
        .unwrap();
    }
    let digest: [u8; 32] = Sha256::new()
        .chain_update(previous)
        .chain_update(2_i64.to_be_bytes())
        .chain_update(&body)
        .finalize()
        .into();
    db.execute(
        "INSERT INTO batches VALUES (2, ?1, ?2)",
        params![body, digest],
    )
    .unwrap();
}

#[test]
fn journal_checks_pending_signatures_and_rejects_impossible_committed_links() {
    let replay = |commit, records| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("member");
        let member = Replica::create_signed(&path, NETWORK, 1, VOTERS, pin()).unwrap();
        let trusted = member.checkpoint().unwrap();
        drop(member);
        append_batch(&path, commit, records);
        Replica::reopen_signed(&path, NETWORK, 1, VOTERS, pin(), trusted)
            .map(|m| m.configuration().version())
    };
    let first = record(None, 1);
    let fork = record(None, 2);
    let next = record(Some(&fork), 3);
    let mut tampered = first.to_bytes();
    tampered[HEADER_BYTES] ^= 1;
    assert_eq!(replay(0, vec![first.to_bytes()]), Ok(0));
    assert_eq!(replay(0, vec![tampered]), Err(Error::Signature));
    assert_eq!(
        replay(1, vec![serde_json::to_vec(&command()).unwrap()]),
        Err(Error::Encoding)
    );
    assert_eq!(replay(1, vec![next.to_bytes()]), Err(Error::Rollback));
    assert_eq!(
        replay(2, vec![first.to_bytes(), next.to_bytes()]),
        Err(Error::Rollback)
    );
    assert_eq!(replay(2, vec![fork.to_bytes(), next.to_bytes()]), Ok(2));
}
