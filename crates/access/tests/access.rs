use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretString};
use tempfile::{TempDir, tempdir};
use uuid::Uuid;
use waymesh_access::{
    AccessStore, BackupCheckpoint, BackupKey, Claim, Device, DeviceProof, DeviceStatus, Error,
    Group, GroupRights, Invite, MAX_INVITE_TTL_SECS, PROOF_WINDOW_SECS, Person, SESSION_TTL_SECS,
    Session,
};

const NOW: i64 = 1_800_000_000;
const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

fn rights(id: &str) -> GroupRights {
    GroupRights {
        policy_group: id.to_owned(),
    }
}

struct Setup {
    db: AccessStore,
    owner: Session,
    password: SecretString,
    group: Group,
    person: Person,
    dir: TempDir,
}

impl Setup {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let mut db = AccessStore::open(dir.path().join("store.db")).unwrap();
        let password: SecretString = Uuid::new_v4().to_string().into();
        db.bootstrap_owner(password.expose_secret(), NOW).unwrap();
        let owner = db.login(password.expose_secret(), NOW).unwrap();
        let token = owner.token.expose_secret();
        let group = db
            .create_group(token, "Home", &rights("family"), NOW)
            .unwrap();
        let person = db.create_person(token, "Example", group.id, NOW).unwrap();
        Self {
            db,
            owner,
            password,
            group,
            person,
            dir,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("store.db")
    }

    fn invite(&mut self) -> Invite {
        self.db
            .issue_invite(self.owner.token.expose_secret(), self.person.id, 600, NOW)
            .unwrap()
    }

    fn pending(&mut self) -> (Device, SigningKey) {
        let invite = self.invite();
        let token = invite.token.expose_secret();
        let key = SigningKey::generate(&mut OsRng);
        let claim = signed(token, &key);
        let device = self.db.claim(token, &claim, IP, NOW).unwrap();
        (device, key)
    }
}

fn signed(token: &str, key: &SigningKey) -> Claim {
    Claim::sign(token, Uuid::new_v4(), "Example phone", "Mobile OS 1", key).unwrap()
}

fn proof(device: &Device, key: &SigningKey, now: i64) -> DeviceProof {
    DeviceProof::sign(device.id, Uuid::new_v4(), now, key)
}

#[test]
fn snapshot_includes_revocations_and_rejects_stale_restore() {
    let mut setup = Setup::new();
    let (device, key) = setup.pending();
    let unused = setup.invite();
    let owner = setup.owner.token.expose_secret();
    let db = &mut setup.db;
    db.approve(owner, device.id, NOW).unwrap();
    let before = setup.dir.path().join("before.db");
    let after = setup.dir.path().join("after.db");
    let r1 = db.backup(owner, &before, NOW).unwrap();
    db.revoke(owner, device.id, NOW + 1).unwrap();
    let r2 = db.backup(owner, &after, NOW + 2).unwrap();
    assert_eq!(r2, r1 + 1);
    assert_eq!(db.backup(owner, &before, NOW + 2), Err(Error::Conflict));
    assert!(matches!(
        AccessStore::open_at_least(&before, r2),
        Err(Error::Rollback)
    ));
    let mut restored = AccessStore::open_at_least(&after, r2).unwrap();
    assert_eq!(restored.control_revision().unwrap(), r2);
    assert_eq!(
        restored.profile(&proof(&device, &key, NOW + 3), NOW + 3),
        Err(Error::Denied)
    );
    assert_eq!(
        restored.list_devices(owner, NOW + 3),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        restored.preview_invite(unused.token.expose_secret(), NOW + 3),
        Err(Error::InvalidInvite)
    );
    assert!(
        db.preview_invite(unused.token.expose_secret(), NOW + 3)
            .is_ok()
    );
    let fresh = restored
        .login(setup.password.expose_secret(), NOW + 4)
        .unwrap();
    assert_eq!(
        restored
            .list_devices(fresh.token.expose_secret(), NOW + 4)
            .unwrap()[0]
            .status,
        DeviceStatus::Revoked
    );
}

#[test]
fn encrypted_recovery_pins_the_exact_branch_on_a_clean_machine() {
    let mut setup = Setup::new();
    let (device, signing_key) = setup.pending();
    let unused = setup.invite();
    let owner = setup.owner.token.expose_secret();
    let password = setup.password.expose_secret();
    let network = setup.db.network_id().unwrap();
    let key = BackupKey::generate().unwrap();
    let media = tempdir().unwrap();
    let base = media.path().join("base");
    let revoked = media.path().join("revoked");
    let divergent = media.path().join("divergent");
    let db = &mut setup.db;
    db.approve(owner, device.id, NOW).unwrap();
    assert_eq!(
        db.backup_verified("wrong", &base, &key, NOW),
        Err(Error::Unauthorized)
    );
    assert!(!base.exists());
    let prior = db.backup_verified(owner, &base, &key, NOW).unwrap();
    assert_eq!(
        db.backup_verified(owner, &base, &key, NOW),
        Err(Error::Conflict)
    );
    db.revoke(owner, device.id, NOW + 1).unwrap();
    let latest = db.backup_verified(owner, &revoked, &key, NOW + 1).unwrap();
    assert_eq!(latest.revision, prior.revision + 1);
    assert_eq!(latest.network_id, network);

    // Fork the identical network before revocation, then take a different change.
    let mut fork = AccessStore::restore_verified(
        &base,
        setup.dir.path().join("fork.db"),
        network,
        &prior,
        &key,
    )
    .unwrap();
    let alternate = fork.login(password, NOW + 1).unwrap();
    fork.create_group(
        alternate.token.expose_secret(),
        "Extra",
        &rights("extra"),
        NOW + 1,
    )
    .unwrap();
    let branch = fork
        .backup_verified(alternate.token.expose_secret(), &divergent, &key, NOW + 2)
        .unwrap();
    assert_eq!(branch.network_id, latest.network_id);
    assert_eq!(branch.revision, latest.revision);
    assert_ne!(branch.sha256, latest.sha256);
    drop(fork);
    drop(setup.db);
    setup.dir.close().unwrap();

    let trusted: BackupCheckpoint =
        serde_json::from_slice(&serde_json::to_vec(&latest).unwrap()).unwrap();
    let recovered_key = BackupKey::from_bytes(*key.expose_bytes());
    drop(key);
    let new_pc = tempdir().unwrap();
    let path = new_pc.path().join("restored.db");
    for rejected in [&base, &divergent] {
        assert!(matches!(
            AccessStore::restore_verified(rejected, &path, network, &trusted, &recovered_key),
            Err(Error::Incompatible)
        ));
        assert!(!path.exists());
    }
    let mut restored =
        AccessStore::restore_verified(&revoked, &path, network, &trusted, &recovered_key).unwrap();
    assert_eq!(restored.network_id(), Ok(network));
    assert_eq!(restored.control_revision(), Ok(latest.revision));
    assert_eq!(
        restored.list_devices(owner, NOW + 2),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        restored.preview_invite(unused.token.expose_secret(), NOW + 2),
        Err(Error::InvalidInvite)
    );
    assert_eq!(
        restored.profile(&proof(&device, &signing_key, NOW + 2), NOW + 2),
        Err(Error::Denied)
    );
    let login = restored.login(password, NOW + 2).unwrap();
    assert_eq!(
        restored
            .list_devices(login.token.expose_secret(), NOW + 2)
            .unwrap()[0]
            .status,
        DeviceStatus::Revoked
    );
}

#[test]
fn encrypted_recovery_rejects_wrong_keys_networks_tampering_and_dirty_targets() {
    use sha2::{Digest, Sha256};
    use std::fs;

    let mut setup = Setup::new();
    let owner = setup.owner.token.expose_secret();
    let network = setup.db.network_id().unwrap();
    let key = BackupKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "BackupKey { .. }");
    let sealed = setup.dir.path().join("sealed");
    let trusted = setup.db.backup_verified(owner, &sealed, &key, NOW).unwrap();
    let dest = tempdir().unwrap();
    let path = dest.path().join("restored.db");
    let reject = |id, pin: &BackupCheckpoint, key: &BackupKey| {
        assert!(matches!(
            AccessStore::restore_verified(&sealed, &path, id, pin, key),
            Err(Error::Incompatible)
        ));
        assert!(!path.exists());
    };
    reject(network, &trusted, &BackupKey::generate().unwrap());
    let other = Uuid::new_v4();
    reject(other, &trusted, &key);
    reject(
        other,
        &BackupCheckpoint {
            network_id: other,
            ..trusted.clone()
        },
        &key,
    );
    reject(
        network,
        &BackupCheckpoint {
            revision: trusted.revision + 1,
            ..trusted.clone()
        },
        &key,
    );
    for suffix in ["-wal", "-journal", "-shm", ""] {
        let sidecar = dest.path().join(format!("restored.db{suffix}"));
        fs::write(&sidecar, b"preserve").unwrap();
        assert!(matches!(
            AccessStore::restore_verified(&sealed, &path, network, &trusted, &key),
            Err(Error::Conflict)
        ));
        assert_eq!(fs::read(&sidecar).unwrap(), b"preserve");
        fs::remove_file(sidecar).unwrap();
        assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);
    }
    let mut bytes = fs::read(&sealed).unwrap();
    assert!(!bytes.windows(15).any(|s| s == b"SQLite format 3"));
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&sealed, &bytes).unwrap();
    reject(network, &trusted, &key);
    // Even replacing the public digest cannot manufacture an authentic tag.
    let changed = BackupCheckpoint {
        sha256: Sha256::digest(&bytes).into(),
        ..trusted.clone()
    };
    reject(network, &changed, &key);
    fs::write(&sealed, &bytes[..4]).unwrap();
    reject(network, &trusted, &key);
}

#[test]
fn previews_are_read_only_and_claims_are_signed_and_bound() {
    let mut setup = Setup::new();
    let first = setup.invite();
    let second = setup.invite();
    let third = setup.invite();
    let token = first.token.expose_secret();
    let other = second.token.expose_secret();
    let owner = setup.owner.token.expose_secret();
    let db = &mut setup.db;
    for ttl in [-1, 0, MAX_INVITE_TTL_SECS + 1] {
        assert!(matches!(
            db.issue_invite(owner, setup.person.id, ttl, NOW),
            Err(Error::Invalid)
        ));
    }
    let before = db.control_revision().unwrap();
    for _ in 0..3 {
        assert_eq!(
            db.preview_invite(token, NOW).unwrap().expires_at,
            first.expires_at
        );
    }
    let key = SigningKey::generate(&mut OsRng);
    let claim = signed(token, &key);
    let mut tampered = claim.clone();
    tampered.model.push('x');
    assert_eq!(
        db.claim(token, &tampered, IP, NOW),
        Err(Error::InvalidProof)
    );
    assert_eq!(db.claim(other, &claim, IP, NOW), Err(Error::InvalidProof));
    assert_eq!(db.control_revision().unwrap(), before);
    let device = db.claim(token, &claim, IP, NOW + 1).unwrap();
    let retry = db
        .claim(token, &claim, "2001:db8::1".parse().unwrap(), NOW + 2)
        .unwrap();
    assert_eq!(device, retry);
    assert_eq!(device.peer_ip, IP);
    assert_eq!(device.requested_at, NOW + 1);
    assert_eq!(device.status, DeviceStatus::Pending);
    assert_eq!(db.control_revision().unwrap(), before + 1);
    assert_eq!(db.preview_invite(token, NOW + 3), Err(Error::InvalidInvite));
    assert_eq!(
        db.claim(token, &signed(token, &key), IP, NOW + 3),
        Err(Error::Replay)
    );
    assert_eq!(
        db.claim(other, &signed(other, &key), IP, NOW + 3),
        Err(Error::Replay)
    );
    let reused_id = Claim::sign(
        other,
        claim.request_id,
        "Example",
        "Test OS",
        &SigningKey::generate(&mut OsRng),
    )
    .unwrap();
    assert_eq!(db.claim(other, &reused_id, IP, NOW + 3), Err(Error::Replay));
    assert!(db.preview_invite(other, NOW + 3).is_ok());
    assert_eq!(
        db.approve("unknown", device.id, NOW + 4),
        Err(Error::Unauthorized)
    );
    db.reject(owner, device.id, NOW + 4).unwrap();
    assert_eq!(db.approve(owner, device.id, NOW + 4), Err(Error::Conflict));
    assert_eq!(db.claim(token, &claim, IP, NOW + 4), Err(Error::Replay));
    assert_eq!(
        db.profile(&proof(&device, &key, NOW + 4), NOW + 4),
        Err(Error::Denied)
    );
    db.cancel_invite(owner, third.id, NOW + 5).unwrap();
    assert_eq!(
        db.preview_invite(third.token.expose_secret(), NOW + 6),
        Err(Error::InvalidInvite)
    );
    assert_eq!(
        db.preview_invite(other, second.expires_at),
        Err(Error::InvalidInvite)
    );
    assert_eq!(
        db.claim(other, &signed(other, &key), IP, second.expires_at),
        Err(Error::InvalidInvite)
    );
}

#[test]
fn concurrent_claims_and_profile_replays_have_one_winner() {
    let mut setup = Setup::new();
    let invite = setup.invite();
    let token = invite.token.expose_secret();
    let gate = Arc::new(Barrier::new(4));
    let before = setup.db.control_revision().unwrap();
    let mut workers = Vec::new();
    for _ in 0..4 {
        let path = setup.path();
        let token = token.to_owned();
        let gate = gate.clone();
        workers.push(thread::spawn(move || {
            let mut store = AccessStore::open(path).unwrap();
            let key = SigningKey::generate(&mut OsRng);
            let claim = signed(&token, &key);
            gate.wait();
            (store.claim(&token, &claim, IP, NOW), key)
        }));
    }
    let mut winners = Vec::new();
    for worker in workers {
        let (result, key) = worker.join().unwrap();
        match result {
            Ok(device) => winners.push((device, key)),
            Err(e) => assert_eq!(e, Error::Replay),
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(setup.db.control_revision().unwrap(), before + 1);
    let (device, key) = winners.pop().unwrap();
    let owner = setup.owner.token.expose_secret();
    assert_eq!(
        setup.db.list_devices(owner, NOW).unwrap(),
        std::slice::from_ref(&device)
    );
    setup.db.approve(owner, device.id, NOW).unwrap();
    let signed = proof(&device, &key, NOW);
    let mut workers = Vec::new();
    for _ in 0..4 {
        let path = setup.path();
        let signed = signed.clone();
        let gate = gate.clone();
        workers.push(thread::spawn(move || {
            let mut store = AccessStore::open(path).unwrap();
            gate.wait();
            store.profile(&signed, NOW)
        }));
    }
    let mut successes = 0;
    for worker in workers {
        match worker.join().unwrap() {
            Ok(_) => successes += 1,
            Err(e) => assert_eq!(e, Error::Replay),
        }
    }
    assert_eq!(successes, 1);
}

#[test]
fn delayed_worker_cannot_replay_after_another_connection_prunes() {
    let mut setup = Setup::new();
    let (device, key) = setup.pending();
    let owner = setup.owner.token.expose_secret();
    setup.db.approve(owner, device.id, NOW).unwrap();
    let revision = setup.db.control_revision().unwrap();
    let mut worker = AccessStore::open(setup.path()).unwrap();
    let used = proof(&device, &key, NOW);
    let profile = worker.profile(&used, NOW).unwrap();
    assert_eq!(format!("{device:?}"), "Device { .. }");
    assert_eq!(format!("{:?}", setup.person), "Person { .. }");
    assert_eq!(format!("{profile:?}"), "Profile { .. }");

    // At T + 61 even a fresh proof from a different worker prunes T's nonce.
    let prune = NOW + PROOF_WINDOW_SECS + 1;
    let fresh = proof(&device, &key, prune);
    setup.db.profile(&fresh, prune).unwrap();
    assert_eq!(worker.profile(&used, prune - 1), Err(Error::InvalidProof));
    assert_eq!(worker.profile(&fresh, prune), Err(Error::Replay));
    let path = setup.path();
    drop(worker);
    drop(setup.db);
    let mut reopened = AccessStore::open(path).unwrap();
    assert_eq!(reopened.profile(&used, prune - 1), Err(Error::InvalidProof));
    assert_eq!(reopened.control_revision().unwrap(), revision);
}

#[test]
fn migration_from_v1_bounds_old_pruning_and_preserves_live_access() {
    let mut setup = Setup::new();
    let (device, key) = setup.pending();
    let owner = setup.owner.token.expose_secret();
    setup.db.approve(owner, device.id, NOW).unwrap();
    let revision = setup.db.control_revision().unwrap();
    let used = proof(&device, &key, NOW);
    setup.db.profile(&used, NOW).unwrap();
    let path = setup.path();
    drop(setup.db);
    let legacy = Connection::open(&path).unwrap();
    legacy
        .execute_batch(
            "DROP TABLE network;
         ALTER TABLE control DROP COLUMN profile_time;
         PRAGMA user_version=1;",
        )
        .unwrap();
    drop(legacy);
    let mut upgraded = AccessStore::open(&path).unwrap();
    let network = upgraded.network_id().unwrap();
    assert_eq!(upgraded.control_revision().unwrap(), revision);
    assert_eq!(upgraded.profile(&used, NOW), Err(Error::InvalidProof));
    let until = NOW + PROOF_WINDOW_SECS;
    assert_eq!(upgraded.profile(&used, until), Err(Error::Replay));
    upgraded
        .profile(&proof(&device, &key, until), until)
        .unwrap();
    drop(upgraded);
    assert_eq!(AccessStore::open(path).unwrap().network_id(), Ok(network));
}

#[test]
fn live_group_rights_follow_people_and_revocation_is_per_device() {
    let mut setup = Setup::new();
    let (phone, k1) = setup.pending();
    let (notebook, k2) = setup.pending();
    let owner = setup.owner.token.expose_secret();
    let db = &mut setup.db;
    let pending = proof(&phone, &k1, NOW);
    assert_eq!(db.profile(&pending, NOW), Err(Error::Pending));
    db.approve(owner, phone.id, NOW + 1).unwrap();
    db.approve(owner, notebook.id, NOW + 1).unwrap();
    assert_eq!(db.profile(&pending, NOW + 1), Err(Error::Replay));
    assert_eq!(
        db.profile(&proof(&phone, &k2, NOW + 1), NOW + 1),
        Err(Error::InvalidProof)
    );
    for skew in [PROOF_WINDOW_SECS + 1, -PROOF_WINDOW_SECS - 1] {
        assert_eq!(
            db.profile(&proof(&phone, &k1, NOW + 1 + skew), NOW + 1),
            Err(Error::InvalidProof)
        );
    }
    let current = db.profile(&proof(&phone, &k1, NOW + 2), NOW + 2).unwrap();
    assert_eq!(current.policy_group, "family");
    assert_eq!(current.group_id, setup.group.id);
    assert_eq!(current.group_version, 1);
    assert_eq!(current.membership_version, 1);
    assert_eq!(
        db.update_group(owner, setup.group.id, 1, &rights("bad id"), NOW + 2),
        Err(Error::Invalid)
    );
    let group = db
        .create_group(owner, "Guests", &rights("guest"), NOW + 2)
        .unwrap();
    let moved = db
        .move_person(owner, setup.person.id, 1, group.id, NOW + 3)
        .unwrap();
    assert_eq!(moved.membership_version, 2);
    assert_eq!(
        db.move_person(owner, setup.person.id, 1, setup.group.id, NOW + 4),
        Err(Error::Conflict)
    );
    let changed = db
        .update_group(owner, group.id, 1, &rights("travel"), NOW + 4)
        .unwrap();
    assert_eq!(
        db.update_group(owner, group.id, 1, &rights("stale"), NOW + 4),
        Err(Error::Conflict)
    );
    assert!(db.list_groups(owner, NOW + 4).unwrap().contains(&changed));
    assert_eq!(db.list_people(owner, NOW + 4).unwrap(), [moved]);
    for (device, key) in [(&phone, &k1), (&notebook, &k2)] {
        let after = db.profile(&proof(device, key, NOW + 5), NOW + 5).unwrap();
        assert_eq!(after.policy_group, "travel");
        assert_eq!(after.group_version, 2);
        assert_eq!(after.membership_version, 2);
        assert_eq!(after.control_revision, db.control_revision().unwrap());
        assert_eq!(after.group_id, group.id);
    }
    db.revoke(owner, phone.id, NOW + 6).unwrap();
    assert_eq!(
        db.profile(&proof(&phone, &k1, NOW + 7), NOW + 7),
        Err(Error::Denied)
    );
    assert_eq!(db.approve(owner, phone.id, NOW + 7), Err(Error::Conflict));
    assert_eq!(
        db.profile(&proof(&notebook, &k2, NOW + 7), NOW + 7)
            .unwrap()
            .policy_group,
        "travel"
    );
}

#[test]
fn no_default_credentials_and_no_cleartext_tokens() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("store.db");
    let mut db = AccessStore::open(&path).unwrap();
    assert!(matches!(db.login("", NOW), Err(Error::Unauthorized)));
    assert_eq!(db.bootstrap_owner("short", NOW), Err(Error::WeakPassword));
    let password = Uuid::new_v4().to_string();
    db.bootstrap_owner(&password, NOW).unwrap();
    assert_eq!(
        db.bootstrap_owner(&password, NOW),
        Err(Error::AlreadyInitialized)
    );
    assert!(matches!(db.login("wrong", NOW), Err(Error::Unauthorized)));
    let session = db.login(&password, NOW + 1).unwrap();
    let owner = session.token.expose_secret();
    assert_eq!(session.expires_at, NOW + 1 + SESSION_TTL_SECS);
    assert!(!format!("{session:?}").contains(owner));
    assert_eq!(db.list_devices(owner, NOW), Err(Error::Unauthorized));
    let g = db
        .create_group(owner, "Test", &rights("test"), NOW + 1)
        .unwrap();
    let p = db
        .create_person(owner, "Test person", g.id, NOW + 1)
        .unwrap();
    let invite = db.issue_invite(owner, p.id, 90, NOW + 1).unwrap();
    assert!(!format!("{invite:?}").contains(invite.token.expose_secret()));
    let wire = serde_json::to_string(&signed(
        invite.token.expose_secret(),
        &SigningKey::generate(&mut OsRng),
    ))
    .unwrap();
    assert!(!wire.contains(invite.token.expose_secret()));
    assert_eq!(
        db.list_devices(owner, session.expires_at),
        Err(Error::Unauthorized)
    );
    drop(db);
    let bytes = std::fs::read(&path).unwrap();
    for secret in [owner, invite.token.expose_secret(), &password] {
        assert!(!bytes.windows(secret.len()).any(|b| b == secret.as_bytes()));
    }
    let raw = Connection::open(&path).unwrap();
    let phc: String = raw
        .query_row("SELECT password_phc FROM owner", [], |r| r.get(0))
        .unwrap();
    assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    drop(raw);
    let mut db = AccessStore::open(path).unwrap();
    db.logout(owner, NOW + 2).unwrap();
    assert_eq!(db.list_devices(owner, NOW + 3), Err(Error::Unauthorized));
}

#[test]
fn failed_attempts_and_password_changes_survive_reopen() {
    let mut setup = Setup::new();
    let path = setup.path();
    // Exercise lockout without making several expensive identical password guesses.
    for _ in 0..5 {
        assert!(matches!(
            setup.db.login(&"x".repeat(1025), NOW),
            Err(Error::Unauthorized)
        ));
    }
    drop(setup.db);
    let mut store = AccessStore::open(path).unwrap();
    let password = setup.password.expose_secret();
    assert!(matches!(
        store.login(password, NOW + 59),
        Err(Error::Throttled)
    ));
    let second = store.login(password, NOW + 60).unwrap();
    let replacement = Uuid::new_v4().to_string();
    let owner = setup.owner.token.expose_secret();
    store
        .change_password(owner, password, &replacement, NOW + 61)
        .unwrap();
    assert_eq!(
        store.list_devices(owner, NOW + 62),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        store.list_devices(second.token.expose_secret(), NOW + 62),
        Err(Error::Unauthorized)
    );
    assert!(matches!(
        store.login(password, NOW + 62),
        Err(Error::Unauthorized)
    ));
    assert!(store.login(&replacement, NOW + 63).is_ok());
}

#[test]
fn migrations_do_not_adopt_or_downgrade_other_stores() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("store.db");
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("CREATE TABLE unrelated(data TEXT);")
        .unwrap();
    assert!(matches!(AccessStore::open(&path), Err(Error::Incompatible)));
    let fresh = dir.path().join("fresh.db");
    assert_eq!(AccessStore::open(&fresh).unwrap().control_revision(), Ok(0));
    let raw = Connection::open(&fresh).unwrap();
    raw.execute_batch("PRAGMA user_version=999;").unwrap();
    assert!(matches!(
        AccessStore::open(&fresh),
        Err(Error::Incompatible)
    ));
}
