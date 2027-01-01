# Waymesh access

`AccessStore` is a synchronous SQLite service for one owner and multiple people. Each person belongs to one group and may enroll multiple independently keyed devices. A profile identifies the current route policy group. The adapter resolves that identifier against the selected policy revision and must deny access if resolution fails.

## Example

The test keeps owner and device operations in one process. Real clients generate and retain the signing key on the device. All `now` parameters are UTC Unix seconds supplied by the server.

```rust
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use secrecy::ExposeSecret;
use uuid::Uuid;
use waymesh_access::{AccessStore, Claim, DeviceProof, GroupRights};

let directory = tempfile::tempdir()?;
let mut access = AccessStore::open(directory.path().join("access.sqlite"))?;
let now = 1_800_000_000;
let password = Uuid::new_v4().to_string(); // Synthetic local fixture.
access.bootstrap_owner(&password, now)?;
let session = access.login(&password, now)?;
let owner = session.token.expose_secret();
let group = access.create_group(owner, "Home", &GroupRights {
    policy_group: "family".into(),
}, now)?;
let person = access.create_person(owner, "Example", group.id, now)?;
let invite = access.issue_invite(owner, person.id, 600, now)?;
let code = invite.token.expose_secret();
access.preview_invite(code, now)?;

let key = SigningKey::generate(&mut OsRng);
let request = Claim::sign(code, Uuid::new_v4(), "Example device", "Test OS", &key)?;
let device = access.claim(code, &request, "192.0.2.10".parse()?, now + 1)?;
access.approve(owner, device.id, now + 2)?;
let proof = DeviceProof::sign(device.id, Uuid::new_v4(), now + 3, &key);
let profile = access.profile(&proof, now + 3)?;
assert_eq!(profile.policy_group, "family");
access.revoke(owner, device.id, now + 4)?;
access.logout(owner, now + 5)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Adapter contract

- Call blocking methods off the async executor. Keep initial owner setup local. Use TLS, request size limits, login rate limits, secure session storage and CSRF protection for cookie-authenticated changes. Deliver opaque secrets once and keep them out of URLs sent to servers, request logs and analytics.
- Owner passwords require at least 15 characters and at most 1024 bytes. Argon2id uses a fresh 128-bit salt, 64 MiB and three passes. Five failed login attempts trigger a 60-second cooldown. Sessions expire after 12 hours. Invite lifetimes range from one second to seven days. Only digests of the random 256-bit bearer tokens enter SQLite.
- A GET may call `preview_invite`. A POST may call `claim` with an Ed25519 signature. A matching retry returns the original pending device until the invite expires. A different claim, reused request ID, reused key or retry after a decision fails. Invite expiry governs initial submission. The owner can approve or reject a pending device after that deadline.
- The owner reviews the reported model and OS, the observed peer IP and the server timestamp. These values do not prove identity. The signature proves possession of the submitted key. A leaked invite can submit a request that still needs owner approval.
- Each profile proof has a random nonce, device ID and timestamp within 60 seconds of server time. The signed bytes for native keystores are exposed by `Claim::signing_bytes` and `DeviceProof::signing_bytes`. Approved devices receive current membership and group versions on each request. Revocation prevents further profile retrieval. The tunnel adapter must separately invalidate issued credentials and terminate active connections.
- Profile transactions persist their server time together with nonce pruning. A delayed worker with an older timestamp gets `InvalidProof`, even after reopening the store. A client may retry with a new proof once server time catches up. Before upgrading a v1 database, stop all old writers. Migration uses the latest retained nonce expiry as a conservative lower bound and may delay profiles by up to 120 seconds with a stable server clock.

## Recovery

### Portable backup

1. Keep the live database in a private directory. Record `AccessStore::network_id()` separately when creating or upgrading the network. Generate a random 32-byte key with `BackupKey::generate()` and keep it in a separate secret store. Losing it prevents recovery.
2. Call `backup_verified(owner_token, new_file, &key, now)`. The SQLite online backup includes committed WAL data, the owner password hash and revocations. It removes sessions and unclaimed invites and checks database integrity. Encryption runs in memory and accepts up to 256 MiB of SQLite pages. Allow memory for several copies. The envelope contains the v1 marker, a random 24-byte nonce, XChaCha20-Poly1305 ciphertext and tag. Authenticated data binds the format, network UUID and exact control revision.
3. Durably retain the encrypted file. Independently pin the returned `BackupCheckpoint` in authenticated, rollback-resistant storage. It includes the network, revision and SHA-256 digest of the entire envelope, distinguishing divergent branches even at the same revision. Serialize checkpoint updates so an older export cannot replace a newer one. Keep an authoritative record of committed control changes. If a later revocation has no matching checkpoint, keep service disabled until you recover that change. Restoring an old checkpoint together with its matching image defeats freshness checks.

### Recovery on a new machine

1. Fence the old writer and stop clients. Retrieve the independently trusted network UUID, latest checkpoint and key. Use `BackupKey::from_bytes` to import the random key. Never derive trust from a file accompanying the archive.
2. Call `AccessStore::restore_verified(archive, new_path, expected_network, &checkpoint, &key)` in a private directory under exclusive control. The database path must be unused. Existing files or SQLite `-wal`, `-shm` and `-journal` siblings are conflicts. Preserve the old directory for investigation and choose a fresh one. Never copy or delete individual journals from a live database. The importer verifies the digest and authentication tag before staging plaintext, then checks SQLite integrity, foreign keys, UUID and revision before publishing the database without overwriting.
3. Check server time and reauthenticate the owner. Nonces and sessions do not advance the control revision. If newer proofs could have been consumed since export, defer profile requests until more than two proof windows (120 seconds) after the old server's last possible acceptance time. Account for clock skew between hosts.

The legacy `backup` method exports **unencrypted** SQLite data. `open_at_least` only enforces a numeric revision floor on a trusted local file. Neither operation checks an external digest or identifies a divergent branch.
