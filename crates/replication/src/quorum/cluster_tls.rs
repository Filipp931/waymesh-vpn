//! Real TCP inside the isolated Linux test container. Only Raft ticks advance elections.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, VecDeque};

use ed25519_dalek::SigningKey;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::{
    Applied, Envelope, MemberCheckpoint, Proposal, Replica,
    transport::{Channel, Endpoint, tests::TestPki},
};
use crate::{Error, signed::SignedSnapshot};

const NETWORK: Uuid = Uuid::from_u128(42);
const THREE: &[u64] = &[1, 2, 3];
const FIVE: &[u64] = &[1, 2, 3, 4, 5];

struct Member {
    replica: Replica,
    endpoint: Endpoint,
}

type Link = (Channel<TcpStream>, Channel<TcpStream>);

async fn link(a: u64, client: &Endpoint, b: u64, server: &Endpoint) -> Link {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap());
    let (outbound, (inbound, _)) = tokio::try_join!(tcp, listener.accept()).unwrap();
    outbound.set_nodelay(true).unwrap();
    inbound.set_nodelay(true).unwrap();
    let name = format!("voter-{b}.example");
    let (left, right) =
        tokio::try_join!(client.connect(outbound, b, &name), server.accept(inbound)).unwrap();
    assert_eq!((left.peer(), right.peer()), (b, a));
    (left, right)
}

struct Cluster {
    voters: &'static [u64],
    owner: SigningKey,
    pki: TestPki,
    members: BTreeMap<u64, Member>,
    links: BTreeMap<(u64, u64), Link>,
    trusted: BTreeMap<u64, MemberCheckpoint>,
    applied: BTreeMap<u64, Vec<Applied>>,
    dir: TempDir,
}

impl Cluster {
    async fn bootstrap(voters: &'static [u64]) -> (Self, SignedSnapshot, Proposal) {
        let mut group = Self {
            voters,
            owner: SigningKey::from_bytes(&[7; 32]),
            pki: TestPki::new(),
            members: BTreeMap::new(),
            links: BTreeMap::new(),
            trusted: BTreeMap::new(),
            applied: BTreeMap::new(),
            dir: tempfile::tempdir().unwrap(),
        };
        group.start(voters).await;
        group.elect(1).await;
        let first = SignedSnapshot::sign(NETWORK, 0, [0; 32], vec![1], &group.owner).unwrap();
        let proposal = group.submit(1, &first).await;
        group.check(voters, &first, &[proposal]);
        (group, first, proposal)
    }

    async fn start(&mut self, ids: &[u64]) {
        let owner = self.owner.verifying_key().to_bytes();
        for &id in ids {
            let path = self.dir.path().join(id.to_string());
            let mut replica = match self.trusted.get(&id) {
                Some(&checkpoint) => {
                    Replica::reopen_signed(path, NETWORK, id, self.voters, owner, checkpoint)
                }
                None => Replica::create_signed(path, NETWORK, id, self.voters, owner),
            }
            .unwrap();
            self.trusted.insert(id, replica.checkpoint().unwrap());
            let endpoint = self.pki.endpoint(&mut replica, 1);
            self.members.insert(id, Member { replica, endpoint });
        }
        self.connect().await;
        self.pump().await;
    }

    async fn connect(&mut self) {
        for (&a, left) in &self.members {
            for (&b, right) in &self.members {
                if a < b && !self.links.contains_key(&(a, b)) {
                    let pair = link(a, &left.endpoint, b, &right.endpoint).await;
                    self.links.insert((a, b), pair);
                }
            }
        }
    }

    fn disconnect(&mut self, ids: &[u64]) {
        self.links
            .retain(|(a, b), _| !ids.contains(a) && !ids.contains(b));
    }

    fn stop(&mut self, ids: &[u64]) {
        self.disconnect(ids);
        for id in ids {
            self.members.remove(id).unwrap();
        }
    }

    fn node(&mut self, id: u64) -> &mut Replica {
        &mut self.members.get_mut(&id).unwrap().replica
    }

    fn collect(&mut self, id: u64, pending: &mut VecDeque<Envelope>) {
        let node = self.node(id);
        let events = node.drain().unwrap();
        // Model independent storage outside every member's restart/rollback domain.
        let checkpoint = node.checkpoint().unwrap();
        self.trusted.insert(id, checkpoint);
        self.applied.entry(id).or_default().extend(events.applied);
        pending.extend(events.messages);
    }

    async fn pump(&mut self) {
        let mut pending = VecDeque::new();
        for &id in self.voters {
            if self.members.contains_key(&id) {
                self.collect(id, &mut pending);
            }
        }
        let mut deliveries = 0;
        while let Some(message) = pending.pop_front() {
            let (from, to) = (message.from(), message.to());
            let Some((a, b)) = self.links.get_mut(&(from.min(to), from.max(to))) else {
                continue;
            };
            deliveries += 1;
            assert!(deliveries < 10_000, "message exchange failed to quiesce");
            let (tx, rx) = if from < to { (a, b) } else { (b, a) };
            let ((), received) = tokio::try_join!(tx.send(&message), rx.recv()).unwrap();
            assert_eq!((received.from(), received.to()), (from, to));
            self.node(to).receive(received).unwrap();
            self.collect(to, &mut pending);
        }
    }

    async fn advance(&mut self, ticks: usize) {
        for _ in 0..ticks {
            for member in self.members.values_mut() {
                member.replica.tick();
            }
            self.pump().await;
        }
    }

    async fn elect(&mut self, first: u64) {
        for (&id, member) in &mut self.members {
            member
                .replica
                .node
                .raft
                .set_randomized_election_timeout(if id == first { 10 } else { 19 });
        }
        self.advance(10).await;
        assert!(self.node(first).is_leader());
    }

    async fn submit(&mut self, leader: u64, record: &SignedSnapshot) -> Proposal {
        let proposal = self.node(leader).propose_signed(record.clone()).unwrap();
        assert_eq!(
            self.node(leader).configuration().version(),
            record.expected_version()
        );
        self.pump().await;
        proposal
    }

    // Keep all acknowledgements across restarts. A minority write, duplicate
    // on replay or unexpected rejection would all fail this comparison.
    fn check(&self, ids: &[u64], latest: &SignedSnapshot, history: &[Proposal]) {
        let expected: Vec<_> = history
            .iter()
            .enumerate()
            .map(|(i, &proposal)| Applied {
                proposal,
                result: Ok(i as u64 + 1),
            })
            .collect();
        for id in ids {
            let state = self.members[id].replica.configuration();
            assert_eq!(self.applied[id], expected, "voter {id}");
            assert_eq!(state.version(), history.len() as u64);
            let actual = state.signed_snapshot().unwrap();
            assert_eq!(actual.record_hash(), latest.record_hash());
            assert_eq!(actual.ciphertext(), latest.ciphertext());
        }
    }
}

#[tokio::test]
async fn isolated_leader_loses_its_pending_write_to_the_new_majority_over_mtls() {
    let (mut group, first, initial) = Cluster::bootstrap(THREE).await;
    let hash = first.record_hash();
    let outsider = SigningKey::from_bytes(&[8; 32]);
    let forged = SignedSnapshot::sign(NETWORK, 1, hash, vec![2], &outsider).unwrap();
    assert_eq!(group.node(1).propose_signed(forged), Err(Error::Signature));
    assert_eq!(
        group.node(1).propose_signed(first.clone()),
        Err(Error::Conflict)
    );
    group.pump().await;
    group.check(THREE, &first, &[initial]);

    group.disconnect(&[1]);
    let losing = SignedSnapshot::sign(NETWORK, 1, hash, vec![2], &group.owner).unwrap();
    let orphan = group.submit(1, &losing).await;
    group.check(THREE, &first, &[initial]);
    group.elect(2).await;
    let winner = SignedSnapshot::sign(NETWORK, 1, hash, vec![3], &group.owner).unwrap();
    let next = group.submit(2, &winner).await;
    assert!(next.term > orphan.term);
    group.advance(10).await;
    assert!(!group.node(1).is_leader());
    group.check(&[1], &first, &[initial]);
    group.check(&[2, 3], &winner, &[initial, next]);

    group.connect().await;
    group.advance(2).await;
    group.check(THREE, &winner, &[initial, next]);
    group.stop(THREE);
    group.start(THREE).await;
    group.check(THREE, &winner, &[initial, next]);
    group.elect(3).await;
    assert_eq!(group.node(3).propose_signed(losing), Err(Error::Conflict));
    // Exercise a snapshot spanning multiple TLS records on the reopened channels.
    let final_record = SignedSnapshot::sign(
        NETWORK,
        2,
        winner.record_hash(),
        vec![4; 32 * 1024],
        &group.owner,
    )
    .unwrap();
    let last = group.submit(3, &final_record).await;
    group.check(THREE, &final_record, &[initial, next, last]);
}

#[tokio::test]
async fn one_surviving_voter_of_three_cannot_acknowledge_or_replay_a_new_version() {
    let (mut group, first, initial) = Cluster::bootstrap(THREE).await;
    group.stop(&[2, 3]);
    let pending =
        SignedSnapshot::sign(NETWORK, 1, first.record_hash(), vec![2], &group.owner).unwrap();
    group.submit(1, &pending).await;
    group.check(&[1], &first, &[initial]);
    group.advance(20).await;
    assert!(!group.node(1).is_leader());
    assert_eq!(group.node(1).propose_signed(pending), Err(Error::NotLeader));
    group.check(&[1], &first, &[initial]);
    group.stop(&[1]);
    group.start(THREE).await;
    group.check(THREE, &first, &[initial]);
}

#[tokio::test]
async fn three_survivors_of_five_commit_and_restore_both_stopped_voters_over_mtls() {
    let (mut group, first, initial) = Cluster::bootstrap(FIVE).await;
    group.stop(&[1, 2]);
    let stale = group.dir.path().join("old-leader");
    std::fs::copy(group.dir.path().join("1"), &stale).unwrap();
    group.elect(3).await;
    let second =
        SignedSnapshot::sign(NETWORK, 1, first.record_hash(), vec![2], &group.owner).unwrap();
    let next = group.submit(3, &second).await;
    assert!(next.term > initial.term);
    group.check(&[3, 4, 5], &second, &[initial, next]);

    group.start(&[1, 2]).await;
    group.check(&[1, 2], &first, &[initial]);
    group.advance(2).await;
    group.check(FIVE, &second, &[initial, next]);
    group.stop(FIVE);
    assert!(matches!(
        Replica::reopen_signed(
            stale,
            NETWORK,
            1,
            FIVE,
            group.owner.verifying_key().to_bytes(),
            group.trusted[&1]
        ),
        Err(Error::Rollback)
    ));
    group.start(FIVE).await;
    group.check(FIVE, &second, &[initial, next]);
}
