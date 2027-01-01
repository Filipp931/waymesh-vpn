# Owner-signed encrypted snapshots

Choose this mode when a separate owner application already encrypts the
**entire network state**. The application must preserve revocations, validate
the contents, use authenticated encryption and manage all encryption keys.
The library accepts 1 through 245,760 opaque bytes. It cannot detect plaintext,
validate the decrypted schema or enforce a revocation hidden in that payload.
Never pass plaintext, credentials or decryption keys to the replication nodes.
The public-policy getters are empty in this mode and cannot authorize access.

Provision the network UUID, mode and one Ed25519 public key independently on
every member. Keep the signing key with the owner. Never derive trust from a
replica, a backup or an incoming record. There is no key rotation or conversion
to public-policy mode. Changing trust requires a separate migration.

## Owner and primary

The owner can sign offline. For version one use the zero hash and version zero.
After a confirmed write, use its version and `record_hash()` as the next parent.
A verified record alone says nothing about whether it was committed.

```rust
use ed25519_dalek::SigningKey;
use uuid::Uuid;
use waymesh_replication::{Error, PrimaryGroup, signed::SignedSnapshot};

// Owner process only. The caller supplies an already encrypted snapshot.
fn publish(network: Uuid, ciphertext: Vec<u8>, key: &SigningKey) -> Result<Vec<u8>, Error> {
    Ok(SignedSnapshot::sign(network, 0, [0; 32], ciphertext, key)?.to_bytes())
}

// Primary process. Authenticate the writer and validate its epoch externally.
fn first_write(network: Uuid, pin: [u8; 32], bytes: &[u8]) -> Result<(), Error> {
    let mut group = PrimaryGroup::new_signed(network, 1, Some(2), pin)?;
    let record = SignedSnapshot::from_bytes(network, pin, bytes)?;
    assert_eq!(group.apply_signed(group.writer(), record)?, 1);
    let image = group.snapshot()?;
    let trusted = group.checkpoint()?;
    // Durably save the image and independently protect the exact checkpoint
    // before acknowledgement. This example keeps both in memory.
    let restored = PrimaryGroup::recover_signed(network, pin, trusted, &image)?;
    assert_eq!(restored.configuration(), group.configuration());
    Ok(())
}
```

With one or two nodes, disable the old writer externally before calling
`replace_primary` with its exact latest checkpoint and identity. There is no
timeout promotion. An epoch change keeps the signed version unchanged but
changes the checkpoint digest. Persist the new image and checkpoint before
serving. Fence stale epochs at every write boundary.

A primary image carries the pinned identity, roles, epoch and latest signed
record only. Recovery requires the exact independent checkpoint, including
the digest, to identify that head. It verifies the signature again. Earlier
links are absent from this compact image. A running standby accepts the same
head or its immediate signed successor through `install_snapshot`. Deliver
intermediate snapshots in order. Never restore an old checkpoint alongside
an old image or bootstrap an existing network from empty state.

## Durable Raft voters

```rust
use std::path::Path;
use uuid::Uuid;
use waymesh_replication::{Error, quorum::Replica};

fn bootstrap(path: &Path, network: Uuid, pin: [u8; 32]) -> Result<(), Error> {
    let voters = &[1, 2, 3];
    let member = Replica::create_signed(path, network, 1, voters, pin)?;
    let trusted = member.checkpoint().unwrap(); // protect independently
    drop(member);
    let restored = Replica::reopen_signed(path, network, 1, voters, pin, trusted)?;
    assert_eq!(restored.configuration().owner_key(), Some(pin));
    Ok(())
}
```

Use one durable journal per voter. Submit `propose_signed` to the leader.
Drive `tick`, `receive` and `drain` normally. Persist the latest member
checkpoint independently on creation and after each drain before forwarding
messages or acknowledging results. Wait for a successful applied result
matching the proposal's term and index in that network. Two proposals can
pass admission for the same parent. Only the first committed write advances
the version. The other returns a conflict, including on replay.

The journal identity binds the mode and owner even when empty. Reopening
verifies the independent member checkpoint and every recorded signature,
including superseded pending entries. Only the committed prefix changes the
view. Each signed commit verifies the signature, version and parent again.
Raft no-ops never advance the snapshot version.

Use authenticated transport between trusted non-Byzantine voters. The
signature authorizes content. It cannot prove quorum, liveness or freshness,
protect Raft metadata from a malicious host, or prevent the owner from signing
competing records. Keep journals in trusted storage. A matching checkpoint
permits a valid local extension after a crash. Rolling back that checkpoint
together with its journal defeats rollback detection. Local reads may be stale.
The owner must obtain a trusted committed head before preparing the next write.
Replication stores ciphertext, signatures, lengths, identities and history.
There is no log compaction or secure erasure.

## Record format v1

The Ed25519 message is the exact concatenation below. All lengths are bytes.

| Field | Encoding |
| --- | --- |
| Domain and schema | ASCII `waymesh/network-snapshot/v1` followed by one zero byte |
| Network | 16 UUID bytes in network order |
| Expected version | 8 unsigned big-endian bytes |
| Previous record hash | 32 bytes, all zero exactly for version zero |
| Already encrypted snapshot | 1 byte to 240 KiB |

Append the 64-byte Ed25519 signature to form the record. Verification uses
`verify_strict`. The SHA-256 digest of that entire record, including the
signature, identifies the next parent. The resulting version is exactly the
expected version plus one. Overflow, unsupported schemas and trailing
modifications fail validation.
