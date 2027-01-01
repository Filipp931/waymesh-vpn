use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
};

use super::*;
use crate::Change;

const NETWORK: Uuid = Uuid::from_u128(42);

fn revoke(expected_version: u64, device: u128) -> Command {
    Command {
        network_id: NETWORK,
        expected_version,
        change: Change::Revoke {
            device: Uuid::from_u128(device),
        },
    }
}

// Deterministic FIFO transport. Election deadlines are pinned only in tests.
// Drop traffic in both directions across a partition, including acknowledgements.
struct Cluster {
    nodes: BTreeMap<u64, Replica>,
    isolated: BTreeSet<u64>,
    outcomes: BTreeMap<u64, Vec<Applied>>,
}

impl Cluster {
    fn new(voters: &[u64]) -> Self {
        Self::with_nodes(
            voters
                .iter()
                .map(|&id| (id, Replica::new(NETWORK, id, voters).unwrap()))
                .collect(),
        )
    }

    fn with_nodes(nodes: BTreeMap<u64, Replica>) -> Self {
        Self {
            nodes,
            isolated: BTreeSet::new(),
            outcomes: BTreeMap::new(),
        }
    }

    fn node(&mut self, id: u64) -> &mut Replica {
        self.nodes.get_mut(&id).unwrap()
    }

    fn pump(&mut self) {
        let mut queue = VecDeque::new();
        for (&id, node) in &mut self.nodes {
            let events = node.drain().unwrap();
            self.outcomes.entry(id).or_default().extend(events.applied);
            queue.extend(events.messages);
        }

        let mut deliveries = 0;
        while let Some(message) = queue.pop_front() {
            if self.isolated.contains(&message.from()) || self.isolated.contains(&message.to()) {
                continue;
            }
            deliveries += 1;
            assert!(deliveries < 10_000, "message exchange failed to quiesce");
            let to = message.to();
            let node = self.node(to);
            node.receive(message).unwrap();
            let events = node.drain().unwrap();
            self.outcomes.entry(to).or_default().extend(events.applied);
            queue.extend(events.messages);
        }
    }

    fn advance(&mut self, ticks: usize) {
        for _ in 0..ticks {
            for node in self.nodes.values_mut() {
                node.tick();
            }
            self.pump();
        }
    }

    fn deadlines(&mut self, first: u64) {
        for (&id, node) in &mut self.nodes {
            node.node
                .raft
                .set_randomized_election_timeout(if id == first { 10 } else { 19 });
        }
    }

    fn elect(&mut self, first: u64) {
        self.deadlines(first);
        self.advance(10);
        assert!(self.nodes[&first].is_leader());
    }

    fn restart(&mut self, id: u64) {
        let old = self.nodes.remove(&id).unwrap();
        self.nodes.insert(id, old.restart().unwrap());
    }
}

fn lifecycle(device: Uuid) -> [Change; 3] {
    let policy = serde_json::from_value(serde_json::json!({
        "revision": 1,
        "channels": [{"id": 1, "tag": "local", "node": "edge", "name": "Edge", "enabled": true}],
        "groups": [{"id": "home", "edges": [], "stages": [{
            "strategy": "priority",
            "members": [{"id": 1, "tier": 0, "weight": 1, "enabled": true}]
        }]}]
    }))
    .unwrap();
    let assign = Change::Assign {
        device,
        policy_group: "home".into(),
    };
    [
        Change::PublishPolicy { policy },
        assign,
        Change::Revoke { device },
    ]
}

#[test]
fn committed_policy_assignment_and_revocation_replay_like_an_independent_primary_snapshot() {
    let mut group = Cluster::new(&[1, 2, 3]);
    group.elect(1);
    let mut primary = crate::PrimaryGroup::new(NETWORK, 1, None).unwrap();
    let device = Uuid::from_u128(77);
    let [publish, assign, revoke] = lifecycle(device);
    for (expected_version, change) in [(0, publish), (1, assign.clone()), (2, revoke)] {
        let command = Command {
            network_id: NETWORK,
            expected_version,
            change,
        };
        let proposal = group.node(1).propose(command.clone()).unwrap();
        assert_eq!(group.nodes[&1].configuration().version(), expected_version);
        group.pump();
        let version = primary.apply(primary.writer(), command).unwrap();
        assert_eq!(version, expected_version + 1);
        for id in 1..=3 {
            assert_eq!(
                group.outcomes[&id].last(),
                Some(&Applied {
                    proposal,
                    result: Ok(version)
                })
            );
            let state = group.nodes[&id].configuration();
            assert_eq!(state, primary.configuration());
            assert_eq!(state.group(device), (version == 2).then_some("home"));
            assert_eq!(state.is_revoked(device), version == 3);
        }
    }

    // The primary recovers a checked image. Each Raft member independently
    // replays its own retained committed log, never the primary's image.
    let restored = crate::PrimaryGroup::recover(
        NETWORK,
        primary.checkpoint().unwrap(),
        &primary.snapshot().unwrap(),
    )
    .unwrap();
    for id in 1..=3 {
        group.restart(id);
        assert_eq!(group.nodes[&id].configuration(), restored.configuration());
    }
    group.elect(2);
    assert_eq!(
        group.node(2).propose(Command {
            network_id: NETWORK,
            expected_version: 3,
            change: assign,
        }),
        Err(Error::Revoked)
    );
}

#[test]
fn partition_elects_a_new_leader_and_overwrites_orphaned_proposals() {
    let mut group = Cluster::new(&[1, 2, 3]);
    group.elect(1);
    let initial = group.node(1).propose(revoke(0, 100)).unwrap();
    group.pump();
    for outcomes in group.outcomes.values() {
        assert_eq!(
            outcomes,
            &[Applied {
                proposal: initial,
                result: Ok(1)
            }]
        );
    }
    group.isolated.insert(1);
    let orphan = group.node(1).propose(revoke(1, 101)).unwrap();
    group.pump();
    assert_eq!(group.nodes[&1].configuration().version(), 1);
    group.elect(2);
    let next = group.node(2).propose(revoke(1, 102)).unwrap();
    group.pump();
    assert!(next.term > orphan.term);
    assert_eq!(group.nodes[&3].configuration().version(), 2);
    assert_eq!(group.nodes[&1].configuration().version(), 1);
    group.advance(10);
    assert!(!group.nodes[&1].is_leader());
    assert_eq!(group.node(1).propose(revoke(1, 101)), Err(Error::NotLeader));

    group.isolated.clear();
    group.advance(2);
    for id in 1..=3 {
        let state = group.nodes[&id].configuration();
        assert_eq!(state, group.nodes[&2].configuration());
        assert_eq!(state.version(), 2);
        assert!(state.is_revoked(Uuid::from_u128(100)));
        assert!(!state.is_revoked(Uuid::from_u128(101)));
        assert!(state.is_revoked(Uuid::from_u128(102)));
        assert!(
            group.outcomes[&id]
                .iter()
                .all(|applied| applied.proposal != orphan)
        );
    }
}

#[test]
fn two_voters_of_four_cannot_commit_and_a_third_restores_progress() {
    let mut group = Cluster::new(&[1, 2, 3, 4]);
    group.elect(1);
    group.isolated.extend([3, 4]);
    group.node(1).propose(revoke(0, 21)).unwrap();
    group.pump();
    assert!(
        group
            .nodes
            .values()
            .all(|node| node.configuration().version() == 0)
    );
    group.restart(2);
    assert_eq!(group.node(2).configuration().version(), 0);
    group.isolated.remove(&3);
    group.advance(2);
    assert_eq!(group.node(1).configuration().version(), 1);
    assert_eq!(group.node(4).configuration().version(), 0);
    group.isolated.clear();
    group.advance(2);
    group.restart(4);
    assert_eq!(
        group.nodes[&4].configuration(),
        group.nodes[&1].configuration()
    );
    assert!(
        group
            .node(4)
            .configuration()
            .is_revoked(Uuid::from_u128(21))
    );
}

#[test]
fn compare_and_set_runs_again_at_commit_even_for_concurrent_proposals() {
    let mut group = Cluster::new(&[1, 2, 3]);
    group.elect(1);
    let a = group.node(1).propose(revoke(0, 11)).unwrap();
    let b = group.node(1).propose(revoke(0, 12)).unwrap();
    group.pump();
    for member in 1..=3 {
        assert_eq!(
            group.outcomes[&member],
            [
                Applied {
                    proposal: a,
                    result: Ok(1)
                },
                Applied {
                    proposal: b,
                    result: Err(Error::Conflict)
                },
            ]
        );
        assert!(
            !group
                .node(member)
                .configuration()
                .is_revoked(Uuid::from_u128(12))
        );
    }
    group.restart(1);
    assert_eq!(
        group.nodes[&1].configuration(),
        group.nodes[&3].configuration()
    );
}

#[test]
fn malformed_membership_and_foreign_messages_fail_closed() {
    for voters in [&[1, 2][..], &[0, 1, 2], &[1, 1, 2, 3], &[2, 3, 4]] {
        assert!(matches!(
            Replica::new(NETWORK, 1, voters),
            Err(Error::Membership)
        ));
    }
    let mut sender = Replica::new(NETWORK, 1, &[1, 2, 3]).unwrap();
    sender.node.campaign().unwrap();
    let mut outgoing = sender.drain().unwrap().messages;
    let message = outgoing.pop().unwrap();
    let mut other = Replica::new(Uuid::from_u128(12), message.to(), &[1, 2, 3]).unwrap();
    assert_eq!(other.receive(message), Err(Error::WrongNetwork));
    let message = outgoing.pop().unwrap();
    let mut other = Replica::new(NETWORK, message.to(), &[1, 2, 3, 4]).unwrap();
    assert_eq!(other.receive(message), Err(Error::Membership));
}

const VOTERS: &[u64] = &[1, 2, 3];

fn durable(dir: &Path) -> Cluster {
    Cluster::with_nodes(
        VOTERS
            .iter()
            .map(|&id| {
                let member =
                    Replica::create(dir.join(id.to_string()), NETWORK, id, VOTERS).unwrap();
                (id, member)
            })
            .collect(),
    )
}

fn migrate(group: Cluster, old: &Path, new: &Path) -> Cluster {
    let mut saved = Vec::new();
    for (id, member) in group.nodes {
        saved.push((
            id,
            member.checkpoint().unwrap(),
            member.node.raft.hard_state(),
        ));
    }
    // Every replica and its MemStorage has now been dropped.
    Cluster::with_nodes(
        saved
            .into_iter()
            .map(|(id, trusted, hard)| {
                let path = new.join(id.to_string());
                std::fs::copy(old.join(id.to_string()), &path).unwrap();
                let mut member = Replica::reopen(&path, NETWORK, id, &[3, 1, 2], trusted).unwrap();
                assert_eq!(member.node.raft.hard_state(), hard);
                assert!(member.drain().unwrap().applied.is_empty());
                (id, member)
            })
            .collect(),
    )
}

#[test]
fn closed_stores_recover_on_new_paths_and_replace_only_an_uncommitted_suffix() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let third = tempfile::tempdir().unwrap();
    let device = Uuid::from_u128(77);
    let [publish, assign, revoke_device] = lifecycle(device);
    let mut group = durable(first.path());
    group.elect(1);
    for (expected_version, change) in [(0, publish), (1, assign.clone())] {
        group
            .node(1)
            .propose(Command {
                network_id: NETWORK,
                expected_version,
                change,
            })
            .unwrap();
        group.pump();
    }
    group.isolated.insert(1);
    let orphan = group.node(1).propose(revoke(2, 99)).unwrap();
    group.pump();
    let mut group = migrate(group, first.path(), second.path());
    assert_eq!(group.node(1).node.raft.raft_log.last_index(), orphan.index);
    assert_eq!(group.node(1).configuration().version(), 2);
    group.elect(2);
    group
        .node(2)
        .propose(Command {
            network_id: NETWORK,
            expected_version: 2,
            change: revoke_device,
        })
        .unwrap();
    group.pump();
    let mut group = migrate(group, second.path(), third.path());
    for (&id, member) in &group.nodes {
        let view = member.configuration();
        assert_eq!(view.version(), 3);
        assert!(view.is_revoked(device));
        assert_eq!(view.group(device), None);
        assert!(!view.is_revoked(Uuid::from_u128(99)));
        assert!(matches!(
            Replica::reopen(
                first.path().join(id.to_string()),
                NETWORK,
                id,
                VOTERS,
                member.checkpoint().unwrap()
            ),
            Err(Error::Rollback)
        ));
    }
    group.elect(3);
    assert_eq!(
        group.node(3).propose(Command {
            network_id: NETWORK,
            expected_version: 3,
            change: assign
        }),
        Err(Error::Revoked)
    );
}

#[test]
fn durable_open_is_exclusive_and_never_bootstraps_or_relabels_a_member() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("voter");
    let created = Replica::create(&path, NETWORK, 1, VOTERS).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    let anchor = created.checkpoint().unwrap();
    let open = || Replica::reopen(&path, NETWORK, 1, VOTERS, anchor);
    assert!(matches!(open(), Err(Error::Store)));
    drop(created);
    assert!(Replica::create(&path, NETWORK, 1, VOTERS).is_err());
    for (network, id, voters) in [
        (Uuid::from_u128(43), 1, VOTERS),
        (NETWORK, 2, VOTERS),
        (NETWORK, 1, &[1, 2, 4]),
    ] {
        assert!(matches!(
            Replica::reopen(&path, network, id, voters, anchor),
            Err(Error::Membership)
        ));
    }
    let reopened = open().unwrap();
    assert!(matches!(open(), Err(Error::Store)));
    drop(reopened);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE batches SET body = zeroblob(4)", [])
        .unwrap();
    assert!(matches!(open(), Err(Error::Store)));
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(open(), Err(Error::Store)));
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn durable_create_rejects_directory_syntax_without_creating_a_file() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["voter/", "voter/."] {
        assert!(matches!(
            Replica::create(dir.path().join(name), NETWORK, 1, VOTERS),
            Err(Error::Store)
        ));
        assert!(!dir.path().join("voter").exists());
    }
}

#[cfg(unix)]
#[test]
fn durable_members_allow_a_directory_alias_but_refuse_a_symlink_to_the_database() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let storage = dir.path().join("storage");
    let alias = dir.path().join("alias");
    std::fs::create_dir(&storage).unwrap();
    symlink(&storage, &alias).unwrap();

    let path = alias.join("voter");
    let member = Replica::create(&path, NETWORK, 1, VOTERS).unwrap();
    let trusted = member.checkpoint().unwrap();
    let real_path = storage.join("voter");
    assert!(matches!(
        Replica::reopen(&real_path, NETWORK, 1, VOTERS, trusted),
        Err(Error::Store)
    ));
    drop(member);
    let reopened = Replica::reopen(&path, NETWORK, 1, VOTERS, trusted).unwrap();
    assert_eq!(reopened.checkpoint(), Some(trusted));
    drop(reopened);

    let link = alias.join("link");
    symlink(&real_path, &link).unwrap();
    assert!(matches!(
        Replica::reopen(&link, NETWORK, 1, VOTERS, trusted),
        Err(Error::Store)
    ));
    assert!(matches!(
        Replica::create(&link, NETWORK, 1, VOTERS),
        Err(Error::Store)
    ));
}

#[test]
fn a_new_journal_cannot_consume_existing_sqlite_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("voter");
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = dir.path().join(format!("voter{suffix}"));
        std::fs::write(&sidecar, b"prior").unwrap();
        assert!(matches!(
            Replica::create(&db, NETWORK, 1, VOTERS),
            Err(Error::Store)
        ));
        assert!(!db.exists());
        assert_eq!(std::fs::read(&sidecar).unwrap(), b"prior");
        std::fs::remove_file(sidecar).unwrap();
    }
}

#[test]
fn failed_storage_suppresses_events_and_stops_the_member() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = durable(dir.path());
    group.elect(1);
    let leader = group.node(1);
    let saved = leader.checkpoint().unwrap();
    leader.disk.as_mut().unwrap().disable_writes();
    leader.propose(revoke(0, 100)).unwrap();
    assert!(matches!(leader.drain(), Err(Error::Store)));
    assert_eq!(leader.checkpoint(), Some(saved));
    assert!(!leader.is_leader());
    assert!(matches!(leader.drain(), Err(Error::Store)));
    assert_eq!(leader.propose(revoke(0, 100)), Err(Error::Store));
    drop(group);
    let member = Replica::reopen(dir.path().join("1"), NETWORK, 1, VOTERS, saved).unwrap();
    assert_eq!(member.configuration().version(), 0);
    assert_eq!(member.checkpoint(), Some(saved));
}

#[test]
fn failed_commit_write_does_not_acknowledge_or_replay_a_proposal() {
    let dir = tempfile::tempdir().unwrap();
    let mut group = durable(dir.path());
    group.elect(1);
    let leader = group.node(1);
    let before = leader.checkpoint().unwrap();
    let proposal = leader.propose(revoke(0, 100)).unwrap();
    let append = leader.drain().unwrap().messages.pop().unwrap();
    let persisted = leader.checkpoint().unwrap();
    assert_ne!(before, persisted);
    let follower = group.node(append.to());
    follower.receive(append).unwrap();
    let response = follower.drain().unwrap().messages.pop().unwrap();
    let leader = group.node(1);
    leader.receive(response).unwrap();
    assert_eq!(leader.node.raft.raft_log.committed, proposal.index);
    leader.disk.as_mut().unwrap().disable_writes();
    assert!(matches!(leader.drain(), Err(Error::Store)));
    assert_eq!(leader.configuration().version(), 0);
    drop(group);

    // The local journal can be ahead of an independently saved checkpoint.
    // The append survived, but no commit marker did.
    let member = Replica::reopen(dir.path().join("1"), NETWORK, 1, VOTERS, before).unwrap();
    assert_eq!(member.checkpoint(), Some(persisted));
    assert_eq!(member.node.raft.raft_log.last_index(), proposal.index);
    assert_eq!(member.configuration().version(), 0);
}

#[test]
fn valid_batch_hash_cannot_make_an_out_of_range_commit_safe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("voter");
    let mut member = Replica::create(&path, NETWORK, 1, VOTERS).unwrap();
    let mut hard = member.node.raft.hard_state();
    hard.term = 1;
    hard.commit = 1;
    member.disk.as_mut().unwrap().persist(&hard, &[]).unwrap();
    let trusted = member.checkpoint().unwrap();
    drop(member);
    assert!(matches!(
        Replica::reopen(path, NETWORK, 1, VOTERS, trusted),
        Err(Error::Store)
    ));
}
