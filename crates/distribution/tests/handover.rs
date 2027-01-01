use ed25519_dalek::SigningKey;
use waymesh_distribution::{
    Cache, Directory, Endpoint, Error as DirectoryError, Node as Server, Trust,
    handover::{Binding, Error, Probe, ProbeResult},
};
use waymesh_migration::{
    Coordinator, Error as MigrationError, Event, Grant, Mode, Node, Progress, Session, Ticket, Uuid,
};

const OLD: Node = Node([1; 32]);
const NEW: Node = Node([2; 32]);
const NOW: u64 = 10;
const EXPIRY: u64 = 20;

fn grant(id: u128) -> Grant {
    Grant {
        network_id: Uuid::from_u128(42),
        device: Uuid::from_u128(id),
        group: "family".into(),
        server: "entry".into(),
        access_revision: 4,
    }
}

fn endpoint(generation: u64, node: Node) -> Endpoint {
    Endpoint {
        generation,
        identity: node.0,
        address: ([192, 0, 2, node.0[0]], 443).into(),
    }
}

fn exchange(endpoint: &Endpoint) -> ProbeResult {
    ProbeResult::Exchange {
        address: endpoint.address,
        identity: Node(endpoint.identity),
    }
}

fn directory(version: u64) -> Directory {
    Directory {
        network_id: grant(1).network_id,
        group: grant(1).group,
        version,
        issued_at: NOW,
        expires_at: EXPIRY,
        mirrors: vec!["https://a.example".into(), "https://b.example".into()],
        nodes: vec![Server {
            id: "entry".into(),
            active: endpoint(1, OLD),
            replacement: Some(endpoint(2, NEW)),
        }],
    }
}

fn signed(directory: &Directory, issuer: u8) -> Cache {
    let key = SigningKey::from_bytes(&[issuer; 32]);
    let mut cache = Cache::new(Trust {
        network_id: directory.network_id,
        group: directory.group.clone(),
        issuer: key.verifying_key().to_bytes(),
        mirrors: directory.mirrors.clone(),
        minimum: None,
    })
    .unwrap();
    cache.accept(&directory.sign(&key).unwrap(), NOW).unwrap();
    cache
}

fn publish(cache: &mut Cache, directory: &Directory) -> Result<(), DirectoryError> {
    let bytes = directory.sign(&SigningKey::from_bytes(&[8; 32])).unwrap();
    cache.accept(&bytes, NOW)
}

fn planned() -> Coordinator {
    let mut c = Coordinator::new(1, OLD, [grant(1), grant(2)]).unwrap();
    c.plan(c.revision(), NEW, [grant(1), grant(2)]).unwrap();
    c
}

fn applied(c: &mut Coordinator, g: &Grant) -> Ticket {
    let ticket = c.publish(c.revision(), g).unwrap();
    for event in [Event::Downloaded, Event::Applied] {
        c.report(c.revision(), &ticket, event).unwrap();
    }
    ticket
}

fn old(cache: &Cache, c: &Coordinator, g: &Grant) -> Binding {
    Binding::bootstrap(cache, NOW, c, g, exchange(&endpoint(1, OLD))).unwrap()
}

fn open(
    binding: &mut Binding,
    cache: &Cache,
    c: &mut Coordinator,
    g: &Grant,
) -> Result<(Session, Endpoint), Error> {
    binding.open(cache, NOW, c, c.revision(), g)
}

fn activate(cache: &Cache, c: &mut Coordinator, g: &Grant) -> Binding {
    let ticket = applied(c, g);
    let probe = Probe::prepare(cache, NOW, c, &ticket).unwrap();
    let observed = exchange(probe.endpoint());
    probe
        .complete(cache, NOW, c, c.revision(), observed)
        .unwrap()
}

#[test]
fn only_an_authenticated_exchange_at_the_signed_address_commits_the_ticket() {
    let g = grant(1);
    let mut c = planned();
    let cache = signed(&directory(7), 8);
    let mut route = old(&cache, &c, &g);
    let mut wrong_address = endpoint(2, NEW);
    wrong_address.address.set_port(444);
    let mut wrong_peer = endpoint(2, NEW);
    wrong_peer.identity = OLD.0;
    for observed in [
        ProbeResult::HandshakeOnly,
        ProbeResult::Failed,
        exchange(&wrong_address),
        exchange(&wrong_peer),
    ] {
        let t = applied(&mut c, &g);
        let probe = Probe::prepare(&cache, NOW, &c, &t).unwrap();
        assert_eq!(probe.endpoint(), &endpoint(2, NEW));
        let rev = c.revision();
        assert_eq!(
            probe
                .complete(&cache, NOW, &mut c, rev, observed)
                .unwrap_err(),
            Error::Unverified
        );
        assert_eq!(c.client(g.device).unwrap().progress, Progress::Failed);
        assert_eq!(
            open(&mut route, &cache, &mut c, &g).unwrap().1,
            endpoint(1, OLD)
        );
    }

    let t = applied(&mut c, &g);
    let late = Probe::prepare(&cache, NOW, &c, &t).unwrap();
    c.report(c.revision(), &t, Event::Failed).unwrap();
    let retry = applied(&mut c, &g);
    let rev = c.revision();
    let observed = exchange(&endpoint(2, NEW));
    assert_eq!(
        late.complete(&cache, NOW, &mut c, rev, observed)
            .unwrap_err(),
        Error::Migration(MigrationError::Stale)
    );
    let mut replacement = Probe::prepare(&cache, NOW, &c, &retry)
        .unwrap()
        .complete(&cache, NOW, &mut c, rev, observed)
        .unwrap();
    assert_eq!(open(&mut route, &cache, &mut c, &g), Err(Error::Mismatch));
    assert_eq!(
        open(&mut replacement, &cache, &mut c, &g).unwrap().1,
        endpoint(2, NEW)
    );
}

#[test]
fn binding_requires_the_exact_grant_issuer_checkpoint_and_endpoint() {
    let mut c = planned();
    let g = grant(1);
    let d = directory(7);
    let cache = signed(&d, 8);
    let mut route = old(&cache, &c, &g);
    let rev = c.revision();
    let mut changes = vec![directory(8); 6];
    changes[0].network_id = Uuid::from_u128(55);
    changes[1].group = "guest".into();
    changes[2].nodes[0].id = "exit".into();
    changes[3].nodes[0].active.identity = [3; 32];
    changes[4].nodes[0].active.address.set_port(444);
    changes[5].nodes[0].replacement = None;
    changes[5].nodes[0].active.generation = 3;
    for changed in changes {
        assert!(open(&mut route, &signed(&changed, 8), &mut c, &g).is_err());
    }
    assert_eq!(
        open(&mut route, &signed(&d, 9), &mut c, &g),
        Err(Error::Directory(DirectoryError::Trust))
    );
    assert_eq!(
        open(&mut route, &signed(&directory(6), 8), &mut c, &g),
        Err(Error::Directory(DirectoryError::Rollback))
    );
    for wrong in [
        grant(2),
        Grant {
            access_revision: 5,
            ..g.clone()
        },
    ] {
        assert_eq!(
            open(&mut route, &cache, &mut c, &wrong),
            Err(Error::Migration(MigrationError::Denied))
        );
    }
    assert_eq!(c.revision(), rev);
    let (pinned, _) = open(&mut route, &cache, &mut c, &g).unwrap();
    let t = applied(&mut c, &g);
    let probe = Probe::prepare(&cache, NOW, &c, &t).unwrap();
    assert_eq!(c.revoke(c.revision(), &g).unwrap(), vec![pinned]);
    let rev = c.revision();
    assert_eq!(
        open(&mut route, &cache, &mut c, &g),
        Err(Error::Migration(MigrationError::Denied))
    );
    assert_eq!(
        probe
            .complete(&cache, NOW, &mut c, rev, exchange(&endpoint(2, NEW)))
            .unwrap_err(),
        Error::Migration(MigrationError::Denied)
    );
    assert_eq!(c.revision(), rev);
}

#[test]
fn a_superseded_or_redirected_candidate_cannot_commit_a_late_exchange() {
    let g = grant(1);
    let mut c = planned();
    let mut cache = signed(&directory(7), 8);
    let ticket = applied(&mut c, &g);
    let rev = c.revision();
    let observed = exchange(&endpoint(2, NEW));
    let probe = Probe::prepare(&cache, NOW, &c, &ticket).unwrap();
    // A separately restored cache with a different address cannot redirect
    // a probe even if the new payload is signed by the same issuer.
    let mut redirected = directory(8);
    let mut peer = endpoint(2, NEW);
    peer.address.set_port(444);
    redirected.nodes[0].replacement = Some(peer);
    assert_eq!(
        probe
            .complete(&signed(&redirected, 8), NOW, &mut c, rev, observed)
            .unwrap_err(),
        Error::Mismatch
    );
    let late = Probe::prepare(&cache, NOW, &c, &ticket).unwrap();
    let mut newer = directory(8);
    newer.nodes[0].active = endpoint(2, NEW);
    newer.nodes[0].replacement = Some(endpoint(3, OLD));
    publish(&mut cache, &newer).unwrap();
    assert_eq!(
        late.complete(&cache, NOW, &mut c, rev, observed)
            .unwrap_err(),
        Error::Mismatch
    );
    assert_eq!(c.revision(), rev);
    assert_eq!(c.route(&g).unwrap().node, OLD);
}

#[test]
fn invalidation_during_the_probe_blocks_commit_and_new_flows_only() {
    let g = grant(1);
    let mut c = planned();
    let mut cache = signed(&directory(7), 8);
    let mut route = old(&cache, &c, &g);
    let (pinned, _) = open(&mut route, &cache, &mut c, &g).unwrap();
    let t = applied(&mut c, &g);
    let rev = c.revision();
    let observed = exchange(&endpoint(2, NEW));
    for (now, error) in [(EXPIRY, DirectoryError::Time), (NOW, DirectoryError::Fork)] {
        let probe = Probe::prepare(&cache, NOW, &c, &t).unwrap();
        if error == DirectoryError::Fork {
            let mut fork = directory(7);
            fork.expires_at += 1;
            assert_eq!(publish(&mut cache, &fork), Err(DirectoryError::Fork));
        }
        assert_eq!(
            probe
                .complete(&cache, now, &mut c, rev, observed)
                .unwrap_err(),
            Error::Directory(error)
        );
        assert_eq!(
            route.open(&cache, now, &mut c, rev, &g),
            Err(Error::Directory(error))
        );
        assert_eq!(c.revision(), rev);
        assert!(c.is_bound(&pinned));
    }
}

#[test]
fn mixed_clients_reprobe_rollback_without_moving_surviving_sessions() {
    let a = grant(1);
    let b = grant(2);
    let mut c = planned();
    let mut cache = signed(&directory(7), 8);
    let mut original = old(&cache, &c, &a);
    let (pinned, _) = open(&mut original, &cache, &mut c, &a).unwrap();
    let late_ticket = applied(&mut c, &a);
    let late = Probe::prepare(&cache, NOW, &c, &late_ticket).unwrap();
    let mut switched = activate(&cache, &mut c, &b);

    c.rollback(c.revision()).unwrap();
    let mut rollback = directory(8);
    rollback.nodes[0].active = endpoint(2, NEW);
    rollback.nodes[0].replacement = Some(endpoint(3, OLD));
    publish(&mut cache, &rollback).unwrap();
    let rev = c.revision();
    assert_eq!(
        late.complete(&cache, NOW, &mut c, rev, exchange(&endpoint(2, NEW)))
            .unwrap_err(),
        Error::Migration(MigrationError::Stale)
    );
    assert_eq!(
        open(&mut original, &cache, &mut c, &a),
        Err(Error::Mismatch)
    );
    let (draining, _) = open(&mut switched, &cache, &mut c, &b).unwrap();
    c.close(c.revision(), &draining).unwrap();
    activate(&cache, &mut c, &b);
    assert_eq!(
        c.retire(c.revision(), Mode::Graceful),
        Err(MigrationError::InUse)
    );
    let mut restored = activate(&cache, &mut c, &a);
    c.retire(c.revision(), Mode::Graceful).unwrap();
    rollback.version += 1;
    rollback.nodes[0].active = endpoint(3, OLD);
    rollback.nodes[0].replacement = None;
    publish(&mut cache, &rollback).unwrap();
    assert_eq!(
        open(&mut restored, &cache, &mut c, &a).unwrap().1,
        endpoint(3, OLD)
    );
    assert_eq!(
        open(&mut original, &cache, &mut c, &a),
        Err(Error::Mismatch)
    );
    assert!(c.is_bound(&pinned));
}
