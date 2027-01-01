use std::{collections::BTreeMap, fs, ops::RangeInclusive};

use ed25519_dalek::SigningKey;
use secrecy::ExposeSecret;
use uuid::Uuid;
use waymesh_access::{AccessStore, BackupKey, Claim, DeviceProof, GroupRights};
use waymesh_policy::{
    Binding, Channel, Decision, Edge, Error, Group, Health, Member, Policy, Request, Stage,
    Strategy,
};
use waymesh_replication::{
    availability::resolve,
    owner::{Head, Mirror, Owner},
    signed::SignedSnapshot,
};

const NETWORK: Uuid = Uuid::from_u128(42);
const ENTRIES: RangeInclusive<u32> = 1..=10;
const EXITS: RangeInclusive<u32> = 11..=40;
type Fleet = BTreeMap<String, Mirror>;

fn node(id: u32) -> String {
    format!("vps-{id}")
}

fn stage(ids: RangeInclusive<u32>) -> Stage {
    Stage {
        strategy: Strategy::Priority,
        members: ids
            .map(|id| Member {
                id,
                tier: 0,
                weight: 1,
                enabled: true,
            })
            .collect(),
    }
}

fn request() -> Request {
    let group = Group {
        id: "family".into(),
        stages: vec![stage(ENTRIES), stage(EXITS)],
        edges: ENTRIES
            .flat_map(|from| EXITS.map(move |to| Edge { from, to }))
            .collect(),
    };
    Request {
        group: group.id.clone(),
        policy: Policy {
            revision: 1,
            channels: (1..=40)
                .map(|id| Channel {
                    id,
                    tag: format!("channel-{id}"),
                    node: node(id),
                    name: format!("Server {id}"),
                    enabled: true,
                })
                .collect(),
            groups: vec![group],
        },
        seq: 0,
        site: 0,
        health: (1..=40)
            .map(|id| Health {
                id,
                online: true,
                rtt_ms: 10,
                mbps: 100,
                loss_bp: 0,
            })
            .collect(),
        down_edges: vec![],
        binding: None,
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn snapshot(parent: Head, byte: u8) -> SignedSnapshot {
    SignedSnapshot::sign(NETWORK, parent.version, parent.hash, vec![byte], &key()).unwrap()
}

fn activate(mirror: &mut Mirror, head: Head) {
    mirror.confirm_current(head).unwrap();
    mirror.mark_applied(head).unwrap();
    mirror.mark_verified(head).unwrap();
}

fn active(network: Uuid, record: &SignedSnapshot, ids: impl IntoIterator<Item = u32>) -> Fleet {
    let pin = key().verifying_key().to_bytes();
    let bytes = record.to_bytes();
    let head = Head::of(record);
    ids.into_iter()
        .map(|id| {
            let mut mirror = Mirror::new(network, pin).unwrap();
            mirror.receive(&bytes).unwrap();
            activate(&mut mirror, head);
            (node(id), mirror)
        })
        .collect()
}

fn routed(decision: Decision, expected: [u32; 2], reuse: bool) -> Binding {
    let Decision::Routed {
        path,
        binding,
        reused,
        ..
    } = decision
    else {
        panic!("expected {expected:?}, got {decision:?}");
    };
    assert_eq!(path, expected);
    assert_eq!(reused, reuse);
    binding
}

#[test]
fn any_one_of_ten_entries_and_one_of_thirty_exits_can_survive() {
    let first = snapshot(Head::GENESIS, 1);
    let head = Head::of(&first);
    let mut fleet = active(NETWORK, &first, 1..=40);
    let request = request();
    for mirror in fleet.values_mut() {
        mirror.disconnect();
    }
    // Keep all forty channel measurements green throughout the partition.
    for entry in ENTRIES {
        activate(fleet.get_mut(&node(entry)).unwrap(), head);
        for exit in EXITS {
            activate(fleet.get_mut(&node(exit)).unwrap(), head);
            routed(
                resolve(request.clone(), head, &fleet, None),
                [entry, exit],
                false,
            );
            fleet.get_mut(&node(exit)).unwrap().disconnect();
        }
        fleet.get_mut(&node(entry)).unwrap().disconnect();
    }
}

#[test]
fn survival_never_overrides_an_edge_channel_or_stage() {
    let first = snapshot(Head::GENESIS, 1);
    let head = Head::of(&first);
    let mut fleet = active(NETWORK, &first, EXITS);
    let denied = |request, fleet: &Fleet| {
        assert!(matches!(
            resolve(request, head, fleet, None),
            Decision::Denied {
                reason: Error::NoRoute { .. }
            }
        ));
    };
    denied(request(), &fleet); // Thirty exits cannot replace one entry.
    fleet.retain(|name, _| name == "vps-40");
    fleet.extend(active(NETWORK, &first, [10]));
    let mut req = request();
    let edge = Edge { from: 10, to: 40 };
    req.policy.groups[0].edges.retain(|e| *e != edge);
    denied(req.clone(), &fleet);
    req.policy.groups[0].edges.push(edge);
    req.down_edges.push(edge);
    denied(req.clone(), &fleet);
    req.down_edges.clear();
    req.policy.channels[39].enabled = false;
    denied(req.clone(), &fleet);
    req.policy.channels[39].enabled = true;
    req.health[39].online = false;
    denied(req, &fleet);
    routed(resolve(request(), head, &fleet, None), [10, 40], false);
    fleet.get_mut(&node(40)).unwrap().disconnect();
    denied(request(), &fleet);
}

#[test]
fn all_channels_follow_the_canonical_vps_and_a_bound_session_cannot_move() {
    let first = snapshot(Head::GENESIS, 1);
    let head = Head::of(&first);
    let mut fleet = active(NETWORK, &first, [1, 3, 11]);
    let mut req = request();
    req.policy.channels[1].node = node(1);
    req.health[0].online = false;
    let binding = routed(resolve(req.clone(), head, &fleet, None), [2, 11], false);
    req.binding = Some(binding);
    routed(
        resolve(req.clone(), head, &fleet, Some(head)),
        [2, 11],
        true,
    );
    for stale in [None, Some(Head::GENESIS)] {
        assert_eq!(
            resolve(req.clone(), head, &fleet, stale),
            Decision::Denied {
                reason: Error::InvalidBinding
            }
        );
    }
    req.health[0].online = true;
    fleet.get_mut(&node(1)).unwrap().disconnect();
    assert_eq!(
        resolve(req.clone(), head, &fleet, Some(head)),
        Decision::Denied {
            reason: Error::BindingUnavailable { stage: 0 }
        }
    );
    req.binding = None;
    routed(resolve(req, head, &fleet, None), [3, 11], false);
}

#[test]
fn returning_servers_must_catch_up_apply_and_pass_checks_before_regaining_priority() {
    let first = snapshot(Head::GENESIS, 1);
    let second = snapshot(Head::of(&first), 2);
    let third = snapshot(Head::of(&second), 3);
    let fourth = snapshot(Head::of(&third), 4);
    let head = Head::of(&fourth);
    let mut fleet = active(NETWORK, &first, 1..=40);
    for id in [10, 40] {
        let mirror = fleet.get_mut(&node(id)).unwrap();
        for record in [&second, &third, &fourth] {
            mirror.receive(&record.to_bytes()).unwrap();
        }
        activate(mirror, head);
    }

    // Even thirty-eight ready copies of an older version cannot override the owner.
    let mut expected = [10, 40];
    routed(resolve(request(), head, &fleet, None), expected, false);
    let fork = Head::of(&snapshot(Head::of(&third), 5));
    assert!(matches!(
        resolve(request(), fork, &fleet, None),
        Decision::Denied { .. }
    ));

    // Return the exits first, then the entries, in descending channel order.
    for id in (11..40).rev().chain((1..10).rev()) {
        let name = node(id);
        let mirror = fleet.get_mut(&name).unwrap();
        mirror.disconnect();
        assert!(mirror.receive(&fourth.to_bytes()).is_err());
        assert!(mirror.catch_up(&third.to_bytes(), head).is_err());
        mirror.catch_up(&fourth.to_bytes(), head).unwrap();
        routed(resolve(request(), head, &fleet, None), expected, false);
        let mirror = fleet.get_mut(&name).unwrap();
        mirror.confirm_current(head).unwrap();
        assert!(mirror.mark_verified(head).is_err());
        mirror.mark_applied(head).unwrap();
        routed(resolve(request(), head, &fleet, None), expected, false);
        fleet.get_mut(&name).unwrap().mark_verified(head).unwrap();
        expected[usize::from(EXITS.contains(&id))] = id;
        routed(resolve(request(), head, &fleet, None), expected, false);
    }
}

fn enroll(
    access: &mut AccessStore,
    token: &str,
    person: Uuid,
    key: &SigningKey,
    now: i64,
) -> Result<Uuid, Box<dyn std::error::Error>> {
    let invite = access.issue_invite(token, person, 600, now)?;
    let code = invite.token.expose_secret();
    let claim = Claim::sign(code, Uuid::new_v4(), "Test", "Test OS", key)?;
    let device = access.claim(code, &claim, "192.0.2.1".parse()?, now)?;
    access.approve(token, device.id, now)?;
    Ok(device.id)
}

#[test]
fn recover_a_new_person_from_either_survivor() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let mut access = AccessStore::open(path.join("access.sqlite"))?;
    let network = access.network_id()?;
    let now = 1_800_000_000;
    let password = Uuid::new_v4().to_string();
    access.bootstrap_owner(&password, now)?;
    let session = access.login(&password, now)?;
    let token = session.token.expose_secret();
    let rights = GroupRights {
        policy_group: "family".into(),
    };
    let group = access.create_group(token, "Home", &rights, now)?;
    let existing = access.create_person(token, "Existing", group.id, now)?;
    let device_key = SigningKey::from_bytes(&[8; 32]);
    let device = enroll(&mut access, token, existing.id, &device_key, now)?;
    let proof = || DeviceProof::sign(device, Uuid::new_v4(), now, &device_key);
    let mut existing_profile = access.profile(&proof(), now)?;

    let pin = key().verifying_key().to_bytes();
    let mut owner = Owner::create(&path.join("backup"), &path.join("checkpoint"), network, pin)?;
    let secret = BackupKey::generate()?;
    let before = path.join("before");
    access.backup_verified(token, &before, &secret, now)?;
    let first = owner.publish(Head::GENESIS, fs::read(before)?, &key())?;
    let current = owner.head()?;
    let mut serving = active(network, &first, 1..=40);
    serving.retain(|name, _| matches!(name.as_str(), "vps-10" | "vps-40"));
    let mut req = request();
    req.group = existing_profile.policy_group.clone();
    let pair = [10, 40];
    req.binding = Some(routed(
        resolve(req.clone(), current, &serving, None),
        pair,
        false,
    ));

    let added = access.create_person(token, "New", group.id, now)?;
    let new_key = SigningKey::from_bytes(&[9; 32]);
    let new_device = enroll(&mut access, token, added.id, &new_key, now)?;
    let new_proof = || DeviceProof::sign(new_device, Uuid::new_v4(), now, &new_key);
    let after = path.join("after");
    let checkpoint = access.backup_verified(token, &after, &secret, now)?;
    let next = owner.publish(current, fs::read(after)?, &key())?;
    let target = owner.head()?;
    assert_eq!(target, Head::of(&next));
    assert!(checkpoint.revision > existing_profile.control_revision);
    existing_profile.control_revision = checkpoint.revision;
    drop(access);

    // Publication alone must not replace the independently authorized serving set.
    routed(
        resolve(req.clone(), current, &serving, Some(current)),
        pair,
        true,
    );
    let mut staged = Fleet::new();
    for id in [40, 10] {
        let mut mirror = Mirror::new(network, pin)?;
        mirror.receive(&first.to_bytes())?;
        mirror.receive(&next.to_bytes())?;
        mirror.confirm_current(target)?;

        // The owner retrieves ciphertext. Neither the recovery key nor the
        // owner's access database is ever passed to the mirror.
        let archive = path.join(format!("copy-{id}"));
        fs::write(&archive, mirror.latest().unwrap().ciphertext())?;
        let destination = path.join(format!("restored-{id}"));
        assert!(matches!(
            AccessStore::restore_verified(
                &archive,
                &destination,
                network,
                &checkpoint,
                &BackupKey::generate()?,
            ),
            Err(waymesh_access::Error::Incompatible)
        ));
        let mut recovered =
            AccessStore::restore_verified(archive, destination, network, &checkpoint, &secret)?;
        let session = recovered.login(&password, now)?;
        let people = recovered.list_people(session.token.expose_secret(), now)?;
        assert!(people.contains(&added));
        assert_eq!(recovered.profile(&proof(), now)?, existing_profile);
        let profile = recovered.profile(&new_proof(), now)?;
        assert_eq!(profile.person_id, added.id);
        assert_eq!(profile.policy_group, rights.policy_group);
        assert_eq!(profile.control_revision, checkpoint.revision);
        mirror.mark_applied(target)?;
        mirror.mark_verified(target)?;
        staged.insert(node(id), mirror);
        let mut new_request = request();
        new_request.group = profile.policy_group;
        let decision = resolve(new_request, target, &staged, None);
        if id == 40 {
            assert!(matches!(
                decision,
                Decision::Denied {
                    reason: Error::NoRoute { .. }
                }
            ));
        } else {
            routed(decision, pair, false);
            // The recovered owner checks fresh grants before invoking the resolver.
            recovered.revoke(session.token.expose_secret(), new_device, now)?;
            assert_eq!(
                recovered.profile(&new_proof(), now),
                Err(waymesh_access::Error::Denied)
            );
            assert!(recovered.profile(&proof(), now).is_ok());
        }
    }
    assert_eq!(
        resolve(req.clone(), target, &staged, Some(current)),
        Decision::Denied {
            reason: Error::InvalidBinding
        }
    );
    routed(resolve(req, target, &staged, Some(target)), pair, true);
    Ok(())
}
