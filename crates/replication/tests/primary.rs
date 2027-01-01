use uuid::Uuid;
use waymesh_policy::{Channel, Group, Member, Policy, Stage, Strategy};
use waymesh_replication::{
    Change, Checkpoint, Command, Error, ExternalFence, PrimaryGroup, Writer,
};

const NETWORK: Uuid = Uuid::from_u128(42);
const DEVICE: Uuid = Uuid::from_u128(45);

fn command(expected_version: u64, change: Change) -> Command {
    Command {
        network_id: NETWORK,
        expected_version,
        change,
    }
}

fn publish(revision: u32, name: &str) -> Change {
    let policy = Policy {
        revision,
        channels: vec![Channel {
            id: 1,
            tag: "v1".into(),
            node: "edge".into(),
            name: "Edge".into(),
            enabled: true,
        }],
        groups: vec![Group {
            id: name.into(),
            stages: vec![Stage {
                strategy: Strategy::Priority,
                members: vec![Member {
                    id: 1,
                    tier: 0,
                    weight: 1,
                    enabled: true,
                }],
            }],
            edges: vec![],
        }],
    };
    Change::PublishPolicy { policy }
}

fn grant() -> Change {
    Change::Assign {
        device: DEVICE,
        policy_group: "family".into(),
    }
}

fn revoke() -> Change {
    Change::Revoke { device: DEVICE }
}

fn primary() -> PrimaryGroup {
    let mut group = PrimaryGroup::new(NETWORK, 1, Some(2)).unwrap();
    let writer = group.writer();
    group
        .apply(writer, command(0, publish(1, "family")))
        .unwrap();
    group.apply(writer, command(1, grant())).unwrap();
    group
}

#[test]
fn validate_whole_policy_before_modifying_assignment_or_version() {
    let mut group = PrimaryGroup::new(NETWORK, 1, None).unwrap();
    let writer = group.writer();
    assert_eq!(
        group.apply(writer, command(0, grant())),
        Err(Error::UnknownGroup)
    );
    assert_eq!(
        group.apply(writer, command(0, publish(0, "family"))),
        Err(Error::InvalidPolicy)
    );
    assert_eq!(group.apply(writer, command(0, publish(1, "family"))), Ok(1));
    assert_eq!(group.apply(writer, command(1, grant())), Ok(2));
    let before = group.snapshot().unwrap();
    assert_eq!(
        group.apply(writer, command(2, publish(1, "family"))),
        Err(Error::InvalidPolicy)
    );
    assert_eq!(
        group.apply(writer, command(2, publish(2, "other"))),
        Err(Error::InvalidPolicy)
    );
    assert_eq!(
        group.apply(writer, command(1, revoke())),
        Err(Error::Conflict)
    );
    let mut foreign = command(2, revoke());
    foreign.network_id = Uuid::from_u128(2);
    assert_eq!(group.apply(writer, foreign), Err(Error::WrongNetwork));
    assert_eq!(group.snapshot().unwrap(), before);
    assert_eq!(group.configuration().group(DEVICE), Some("family"));
    assert_eq!(group.apply(writer, command(2, revoke())), Ok(3));
    assert_eq!(
        group.apply(writer, command(3, grant())),
        Err(Error::Revoked)
    );
    assert_eq!(group.configuration().group(DEVICE), None);
    assert_eq!(group.apply(writer, command(3, publish(2, "other"))), Ok(4));
}

#[test]
fn replacing_a_writer_requires_fencing_the_exact_latest_commit_and_epoch() {
    let mut group = primary();
    let old = group.writer();
    let stale = group.checkpoint().unwrap();
    let standby = Writer { node: 2, epoch: 1 };
    assert_eq!(
        group.apply(standby, command(2, revoke())),
        Err(Error::WrongWriter)
    );
    group.apply(old, command(2, revoke())).unwrap();
    let fence = |last_commit| ExternalFence {
        disabled: old,
        last_commit,
    };
    assert_eq!(
        group.replace_primary(2, fence(stale)),
        Err(Error::FenceMismatch)
    );
    assert_eq!(
        group.replace_primary(3, fence(group.checkpoint().unwrap())),
        Err(Error::Membership)
    );
    let new = group
        .replace_primary(2, fence(group.checkpoint().unwrap()))
        .unwrap();
    assert_eq!(new, Writer { node: 2, epoch: 2 });
    assert_eq!(group.configuration().version(), 4);
    assert_eq!(group.standby(), Some(1));
    assert_eq!(
        group.apply(old, command(4, grant())),
        Err(Error::WrongWriter)
    );
    assert_eq!(
        group.apply(standby, command(4, grant())),
        Err(Error::WrongWriter)
    );
    assert_eq!(group.apply(new, command(4, grant())), Err(Error::Revoked));
    assert_eq!(
        group.replace_primary(1, fence(group.checkpoint().unwrap())),
        Err(Error::FenceMismatch)
    );
}

#[test]
fn checkpoint_is_independent_of_the_recovered_image() {
    let mut group = primary();
    let stale = group.snapshot().unwrap();
    let writer = group.writer();
    group.apply(writer, command(2, revoke())).unwrap();
    let latest = group.snapshot().unwrap();
    let record = serde_json::to_vec(&group.checkpoint().unwrap()).unwrap();
    let trusted: Checkpoint = serde_json::from_slice(&record).unwrap();
    assert!(matches!(
        PrimaryGroup::recover(NETWORK, trusted, &stale),
        Err(Error::Snapshot)
    ));
    assert!(matches!(
        PrimaryGroup::recover(DEVICE, trusted, &latest),
        Err(Error::WrongNetwork)
    ));
    let mut damaged = latest.clone();
    damaged[0] ^= 1;
    assert!(matches!(
        PrimaryGroup::recover(NETWORK, trusted, &damaged),
        Err(Error::Snapshot)
    ));
    let mut recovered = PrimaryGroup::recover(NETWORK, trusted, &latest).unwrap();
    assert_eq!(recovered.configuration(), group.configuration());
    assert_eq!(
        recovered.apply(writer, command(3, grant())),
        Err(Error::Revoked)
    );
}

#[test]
fn passive_install_rejects_a_higher_version_missing_a_known_tombstone() {
    let mut source = primary();
    let writer = source.writer();
    let mut copy = primary();
    source.apply(writer, command(2, revoke())).unwrap();
    let newest = source.checkpoint().unwrap();
    let snapshot = source.snapshot().unwrap();
    copy.install_snapshot(newest, &snapshot).unwrap();
    copy.install_snapshot(newest, &snapshot).unwrap();
    let mut fork = primary();
    let install = |copy: &mut PrimaryGroup, other: &PrimaryGroup| {
        copy.install_snapshot(other.checkpoint().unwrap(), &other.snapshot().unwrap())
    };
    assert_eq!(install(&mut copy, &fork), Err(Error::Rollback));
    fork.apply(writer, command(2, publish(2, "family")))
        .unwrap();
    assert_eq!(install(&mut copy, &fork), Err(Error::Rollback));
    fork.apply(writer, command(3, publish(3, "family")))
        .unwrap();
    assert_eq!(install(&mut copy, &fork), Err(Error::Rollback));
    assert_eq!(copy.checkpoint().unwrap(), newest);
    assert!(copy.configuration().is_revoked(DEVICE));
}

#[test]
fn unknown_devices_can_be_tombstoned_before_approval() {
    let mut group = PrimaryGroup::new(NETWORK, 1, None).unwrap();
    let writer = group.writer();
    assert_eq!(group.apply(writer, command(0, revoke())), Ok(1));
    assert_eq!(group.apply(writer, command(1, publish(1, "family"))), Ok(2));
    assert_eq!(
        group.apply(writer, command(2, grant())),
        Err(Error::Revoked)
    );
    assert_eq!(group.configuration().group(DEVICE), None);
}

#[test]
fn command_decoder_rejects_unrecognized_secret_fields() {
    let mut input = serde_json::to_value(command(0, publish(1, "family"))).unwrap();
    input["change"]["policy"]["channels"][0]["private_key"] = "unexpected".into();
    assert!(serde_json::from_value::<Command>(input).is_err());
    let mut input = serde_json::to_value(command(1, grant())).unwrap();
    input["change"]["token"] = "unexpected".into();
    assert!(serde_json::from_value::<Command>(input).is_err());
}
