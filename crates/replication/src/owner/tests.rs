use std::{fs, sync::Barrier, thread};

use super::*;

const NETWORK: Uuid = Uuid::from_u128(17);

struct Fixture {
    _dir: tempfile::TempDir,
    backup: PathBuf,
    checkpoint: PathBuf,
    key: SigningKey,
    pin: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let pin = key.verifying_key().to_bytes();
        let backup = dir.path().join("backup.sqlite");
        let checkpoint = dir.path().join("checkpoint.sqlite");
        Owner::create(&backup, &checkpoint, NETWORK, pin).unwrap();
        Self {
            _dir: dir,
            backup,
            checkpoint,
            key,
            pin,
        }
    }

    fn open(&self) -> Local<Owner> {
        Owner::reopen(&self.backup, &self.checkpoint, NETWORK, self.pin)
    }

    fn signed(&self, parent: Head, byte: u8) -> SignedSnapshot {
        SignedSnapshot::sign(NETWORK, parent.version, parent.hash, vec![byte], &self.key).unwrap()
    }
}

#[test]
fn encrypted_copy_survives_without_any_mirrors() {
    let f = Fixture::new();
    let mut owner = f.open().unwrap();
    let first = owner.publish(Head::GENESIS, vec![1], &f.key).unwrap();
    let head = Head::of(&first);
    drop(owner);
    let mut owner = f.open().unwrap();
    assert_eq!(owner.latest().unwrap(), Some(first));
    assert_eq!(
        owner.resume(&f.key).unwrap().as_ref().map(Head::of),
        Some(head)
    );
    for stale in [
        Head::GENESIS,
        Head { version: 2, ..head },
        Head {
            hash: [5; 32],
            ..head
        },
    ] {
        assert_eq!(
            owner.publish(stale, vec![2], &f.key),
            Err(Error::Conflict.into())
        );
    }
    let next = owner.publish(head, vec![2], &f.key).unwrap();
    assert_eq!(next.previous_hash(), head.hash);
    drop(owner);
    assert_eq!(f.open().unwrap().latest().unwrap(), Some(next));
    for path in [&f.backup, &f.checkpoint] {
        assert!(
            !fs::read(path)
                .unwrap()
                .windows(32)
                .any(|bytes| bytes == f.key.as_bytes())
        );
    }
}

#[test]
fn two_connections_race_on_the_same_parent() {
    let f = Fixture::new();
    let mut a = f.open().unwrap();
    let mut b = f.open().unwrap();
    let first = a.publish(Head::GENESIS, vec![1], &f.key).unwrap();
    let expected = Head::of(&first);
    let barrier = Barrier::new(2);
    let attempts = thread::scope(|s| {
        let left = s.spawn(|| {
            barrier.wait();
            a.publish(expected, vec![2], &f.key)
        });
        barrier.wait();
        let right = b.publish(expected, vec![3], &f.key);
        [left.join().unwrap(), right]
    });
    let winners: Vec<_> = attempts.into_iter().flatten().collect();
    assert_eq!(winners.len(), 1);
    drop((a, b));
    let mut restored = f.open().unwrap();
    assert_eq!(restored.latest().unwrap().as_ref(), winners.first());
    assert_eq!(
        restored.publish(expected, vec![4], &f.key),
        Err(Error::Conflict.into())
    );
}

#[test]
#[cfg(target_os = "linux")]
fn interrupted_commit_recovers_only_the_reserved_bytes() {
    const CHILD: &str = "WAYMESH_TEST_OWNER_CRASH";
    if std::env::var_os(CHILD).is_some() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let owner = Owner::reopen(
            Path::new("backup.sqlite"),
            Path::new("checkpoint.sqlite"),
            NETWORK,
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        owner.reserve(Head::GENESIS, &[1], &key).unwrap();
        let tx = Transaction::new_unchecked(&owner.db, TransactionBehavior::Immediate).unwrap();
        let record = SignedSnapshot::sign(NETWORK, 0, [0; 32], vec![1], &key).unwrap();
        Owner::write_image(&tx, &record).unwrap();
        tx.cache_flush().unwrap();
        assert_eq!(owner.latest(), Err(OwnerError::Store));
        std::process::exit(42); // Skip connection close and transaction rollback.
    }

    let f = Fixture::new();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "owner::tests::interrupted_commit_recovers_only_the_reserved_bytes",
        ])
        .current_dir(f._dir.path())
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert_eq!(child.code(), Some(42));
    let mut owner = f.open().unwrap();
    assert_eq!(
        owner.publish(Head::GENESIS, vec![2], &f.key),
        Err(OwnerError::Pending)
    );
    assert_eq!(
        owner.resume(&f.key).unwrap(),
        Some(f.signed(Head::GENESIS, 1))
    );
}

#[test]
fn failure_before_reservation_rolls_back_both_files() {
    let f = Fixture::new();
    let mut owner = f.open().unwrap();
    owner
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER fail BEFORE UPDATE OF intent ON main.checkpoint
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    assert_eq!(
        owner.publish(Head::GENESIS, vec![1], &f.key),
        Err(OwnerError::Store)
    );
    drop(owner);
    let mut owner = f.open().unwrap();
    assert_eq!(owner.resume(&f.key).unwrap(), None);
    owner.publish(Head::GENESIS, vec![2], &f.key).unwrap();
}

#[test]
fn failure_after_signing_only_allows_the_reserved_image_after_restart() {
    let f = Fixture::new();
    let mut owner = f.open().unwrap();
    let first = owner.publish(Head::GENESIS, vec![1], &f.key).unwrap();
    let parent = Head::of(&first);
    owner
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER fail BEFORE UPDATE OF hash ON main.checkpoint
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    assert_eq!(
        owner.publish(parent, vec![2], &f.key),
        Err(OwnerError::Store)
    );
    assert_eq!(owner.latest(), Err(OwnerError::Pending));
    drop(owner);
    let mut owner = f.open().unwrap();
    assert_eq!(
        owner.publish(parent, vec![3], &f.key),
        Err(OwnerError::Pending)
    );
    assert_eq!(
        owner.resume(&SigningKey::from_bytes(&[8; 32])),
        Err(Error::Signature.into())
    );
    let intended = f.signed(parent, 2);
    assert_eq!(owner.resume(&f.key).unwrap(), Some(intended.clone()));
    drop(owner);
    assert_eq!(f.open().unwrap().resume(&f.key).unwrap(), Some(intended));
}

#[test]
fn corrupt_checkpoint_after_commit_suppresses_publication() {
    let f = Fixture::new();
    let mut owner = f.open().unwrap();
    owner
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER corrupt AFTER UPDATE OF hash ON main.checkpoint
         BEGIN UPDATE checkpoint SET hash=zeroblob(32); END;",
        )
        .unwrap();
    assert_eq!(
        owner.publish(Head::GENESIS, vec![1], &f.key),
        Err(Error::Rollback.into())
    );
    drop(owner);
    assert!(matches!(f.open(), Err(OwnerError::Record(Error::Rollback))));
}

#[test]
fn stale_or_changed_backup_cannot_replace_the_checkpoint() {
    let f = Fixture::new();
    let old = fs::read(&f.backup).unwrap();
    let owner = f.open().unwrap();
    owner.reserve(Head::GENESIS, &[1], &f.key).unwrap();
    drop(owner);
    let pending = fs::read(&f.backup).unwrap();
    Connection::open(&f.backup)
        .unwrap()
        .execute("UPDATE backup SET pending=x'02'", [])
        .unwrap();
    assert!(f.open().is_err());
    fs::write(&f.backup, pending).unwrap();
    f.open().unwrap().resume(&f.key).unwrap();
    fs::write(&f.backup, old).unwrap();
    assert!(matches!(f.open(), Err(OwnerError::Record(Error::Rollback))));
}

#[test]
fn owner_needs_two_distinct_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = dir.path().join("checkpoint");
    let pin = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    for path in [
        checkpoint.clone(),
        dir.path().join("backup/"),
        PathBuf::from(":memory:"),
    ] {
        assert!(Owner::create(&path, &checkpoint, NETWORK, pin).is_err());
        assert!(!checkpoint.exists());
    }
}

#[test]
fn owner_reopens_independent_paths_with_non_ascii_names() {
    let backup_dir = tempfile::tempdir().unwrap();
    let checkpoint_dir = tempfile::tempdir().unwrap();
    let backup = backup_dir.path().join("копия владельца.sqlite");
    let checkpoint = checkpoint_dir.path().join("контроль.sqlite");
    let key = SigningKey::from_bytes(&[7; 32]);
    let pin = key.verifying_key().to_bytes();
    let mut owner = Owner::create(&backup, &checkpoint, NETWORK, pin).unwrap();
    let record = owner.publish(Head::GENESIS, vec![1], &key).unwrap();
    drop(owner);
    let restored = Owner::reopen(&backup, &checkpoint, NETWORK, pin).unwrap();
    assert_eq!(restored.latest().unwrap(), Some(record));
}

#[cfg(unix)]
#[test]
fn owner_resolves_directory_aliases_but_never_follows_a_database_link() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new();
    let parent = tempfile::tempdir().unwrap();
    let alias = parent.path().join("alias");
    symlink(f._dir.path(), &alias).unwrap();
    let vault = alias.join("backup.sqlite");
    let checkpoint = alias.join("checkpoint.sqlite");
    Owner::reopen(&vault, &checkpoint, NETWORK, f.pin).unwrap();
    let link = alias.join("link");
    symlink(&vault, &link).unwrap();
    assert!(Owner::reopen(&link, &checkpoint, NETWORK, f.pin).is_err());
    fs::remove_file(&link).unwrap();
    symlink(&checkpoint, &link).unwrap();
    assert!(Owner::reopen(&vault, &link, NETWORK, f.pin).is_err());
}

#[test]
fn owner_reserves_sqlite_sidecars_before_creating_either_file() {
    let dir = tempfile::tempdir().unwrap();
    let pin = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    let db = dir.path().join("state");
    let other = dir.path().join("other");
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = dir.path().join(format!("state{suffix}"));
        for (backup, checkpoint) in [(&db, &sidecar), (&sidecar, &db)] {
            assert!(Owner::create(backup, checkpoint, NETWORK, pin).is_err());
            assert!(!db.exists() && !sidecar.exists());
        }
        fs::write(&sidecar, b"prior").unwrap();
        for (backup, checkpoint) in [(&db, &other), (&other, &db)] {
            assert!(Owner::create(backup, checkpoint, NETWORK, pin).is_err());
            assert!(!db.exists() && !other.exists());
            assert_eq!(fs::read(&sidecar).unwrap(), b"prior");
        }
        fs::remove_file(sidecar).unwrap();
    }
}

#[test]
fn independent_scope_files_and_signer_are_mandatory_even_at_genesis() {
    let f = Fixture::new();
    let other = Fixture::new();
    let key = SigningKey::from_bytes(&[8; 32]);
    assert!(Owner::reopen(&f.backup, &other.checkpoint, NETWORK, f.pin).is_err());
    assert!(
        Owner::reopen(
            &f.backup,
            &f.checkpoint,
            NETWORK,
            key.verifying_key().to_bytes()
        )
        .is_err()
    );
    assert!(Owner::reopen(&f.backup, &f.checkpoint, Uuid::from_u128(18), f.pin).is_err());
    assert!(Owner::create(&f.backup, &f.checkpoint, NETWORK, f.pin).is_err());
    let mut owner = f.open().unwrap();
    assert_eq!(
        owner.publish(Head::GENESIS, vec![1], &key),
        Err(Error::Signature.into())
    );
    for invalid in [vec![], vec![0; MAX_CIPHERTEXT_BYTES + 1]] {
        assert!(owner.publish(Head::GENESIS, invalid, &f.key).is_err());
    }
    assert_eq!(owner.latest().unwrap(), None);
    drop(owner);
    fs::remove_file(&f.checkpoint).unwrap();
    assert!(f.open().is_err());
    assert!(!f.checkpoint.exists());
}

#[test]
fn mirror_rejects_wrong_authority_reordering_and_forks() {
    let f = Fixture::new();
    let a = f.signed(Head::GENESIS, 1);
    let b = f.signed(Head::of(&a), 2);
    let fork = f.signed(Head::GENESIS, 3);
    let child = f.signed(Head::of(&fork), 4);
    let mut mirror = Mirror::new(NETWORK, f.pin).unwrap();
    assert!(mirror.receive(&b.to_bytes()).is_err());
    assert!(
        Mirror::new(Uuid::from_u128(18), f.pin)
            .unwrap()
            .receive(&a.to_bytes())
            .is_err()
    );
    let pin = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    assert!(
        Mirror::new(NETWORK, pin)
            .unwrap()
            .receive(&a.to_bytes())
            .is_err()
    );
    let mut bad = a.to_bytes();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(mirror.receive(&bad), Err(Error::Signature));
    assert_eq!(mirror.receive(&a.to_bytes()), Ok(Head::of(&a)));
    for conflict in [&fork, &child] {
        assert!(mirror.receive(&conflict.to_bytes()).is_err());
        assert!(
            mirror
                .catch_up(&conflict.to_bytes(), Head::of(conflict))
                .is_err()
        );
    }
    assert_eq!(mirror.latest(), Some(&a));
    mirror.receive(&b.to_bytes()).unwrap();
    assert!(mirror.receive(&a.to_bytes()).is_err());
    assert!(mirror.catch_up(&a.to_bytes(), Head::of(&a)).is_err());
    assert_eq!(mirror.latest(), Some(&b));
}

#[test]
fn returning_mirror_requires_fresh_head_application_and_verification() {
    let f = Fixture::new();
    let mut mirror = Mirror::new(NETWORK, f.pin).unwrap();
    let a = f.signed(Head::GENESIS, 1);
    let b = f.signed(Head::of(&a), 2);
    let c = f.signed(Head::of(&b), 3);
    let target = Head::of(&c);
    assert!(mirror.confirm_current(Head::GENESIS).is_err());
    let old = mirror.receive(&a.to_bytes()).unwrap();
    assert!(mirror.receive(&c.to_bytes()).is_err());
    assert!(mirror.catch_up(&c.to_bytes(), Head::of(&b)).is_err());
    assert_eq!(mirror.catch_up(&c.to_bytes(), target), Ok(target));
    assert!(!mirror.is_ready(target));
    assert!(mirror.mark_applied(target).is_err());
    assert!(mirror.confirm_current(old).is_err());
    mirror.confirm_current(target).unwrap();
    assert!(mirror.mark_verified(target).is_err());
    assert!(mirror.mark_applied(old).is_err());
    mirror.mark_applied(target).unwrap();
    assert!(!mirror.is_ready(target));
    mirror.mark_verified(target).unwrap();
    assert_eq!(mirror.receive(&c.to_bytes()), Ok(target));
    assert!(mirror.is_ready(target));
    assert!(!mirror.is_ready(old));
    mirror.disconnect();
    assert!(!mirror.is_ready(target));
    assert!(mirror.mark_verified(target).is_err());
    mirror.confirm_current(target).unwrap();
    mirror.mark_applied(target).unwrap();
    mirror.mark_verified(target).unwrap();
    let d = f.signed(target, 4);
    let next = mirror.receive(&d.to_bytes()).unwrap();
    assert!(!mirror.is_ready(target));
    assert!(!mirror.is_ready(next));
}
