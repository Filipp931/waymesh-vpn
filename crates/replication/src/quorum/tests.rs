use std::collections::{BTreeMap, VecDeque};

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
        let nodes = voters
            .iter()
            .map(|&id| (id, Replica::new(NETWORK, id, voters).unwrap()))
            .collect();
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

#[test]
fn committed_policy_assignment_and_revocation_replay_like_an_independent_primary_snapshot() {
    let mut group = Cluster::new(&[1, 2, 3]);
    group.elect(1);
    let mut primary = crate::PrimaryGroup::new(NETWORK, 1, None).unwrap();
    let policy = serde_json::from_value(serde_json::json!({
        "revision": 1,
        "channels": [{"id": 1, "tag": "local", "node": "edge", "name": "Edge", "enabled": true}],
        "groups": [{"id": "home", "edges": [], "stages": [{
            "strategy": "priority",
            "members": [{"id": 1, "tier": 0, "weight": 1, "enabled": true}]
        }]}]
    }))
    .unwrap();
    let device = Uuid::from_u128(77);
    let assign = Change::Assign {
        device,
        policy_group: "home".into(),
    };
    for (expected_version, change) in [
        (0, Change::PublishPolicy { policy }),
        (1, assign.clone()),
        (2, Change::Revoke { device }),
    ] {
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
