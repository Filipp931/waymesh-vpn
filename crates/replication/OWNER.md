# Single owner and relay mirrors

One trusted PC can add a member or revoke access while all relays are offline.
It needs its current encrypted backup, independent checkpoint and the owner's
keys. Relay count never enters the write decision. Ten entry and thirty exit
servers can shrink to one of each. Traffic still needs a permitted, working
path and the right profile. A local write alone cannot enforce a revocation on
an unreachable server. Use Raft separately if several management voters must
agree on writes.

## Publish from the owner

Provision the network UUID and Ed25519 public key independently. Use exactly
one fixed pair of files for the network. The owner application validates
and encrypts the entire next state, including all revocations, before calling
this library. It supplies the head of the state it edited. Never relabel a
stale edit with a newer head. On conflict, recover the current image, decrypt
it and reapply the requested change. The library treats the encrypted bytes
as opaque and cannot detect plaintext or enforce a revocation inside them.

```rust
use ed25519_dalek::SigningKey;
use waymesh_replication::owner::{Head, Owner, OwnerError};

fn publish(
    owner: &mut Owner, edited: Head, ciphertext: Vec<u8>, key: &SigningKey,
) -> Result<Vec<u8>, OwnerError> {
    let record = owner.publish(edited, ciphertext, key)?;
    Ok(record.to_bytes())
}
```

Use `Owner::create(backup_path, checkpoint_path, network, pin)` once. The initial
head is `Head::GENESIS`. Every later start uses `Owner::reopen` with the same
parameters. Only the owner uses these files. Client devices and relays never
receive them. Keep both signing and decryption keys outside the databases.

1. `BEGIN IMMEDIATE` serializes writers across connections. The owner checks
   the signed backup against both the expected version and record hash and
   the independent checkpoint. It saves the proposed ciphertext in the backup
   and its SHA-256 digest in the checkpoint in one durable transaction.
2. A second transaction checks that reservation before signing. It stores the
   signed snapshot, advances the checkpoint and clears the reservation.
   The owner rereads and verifies the committed head before releasing bytes.
3. On a write error the outcome may be unknown. Stop delivery. Reopen and use
   `resume(key)` to finish a pending reservation with the exact original bytes
   or read the already committed result. Compare the result to the intended
   change before retrying. `latest()` returns the last signed encrypted backup
   even when there are no reachable mirrors. An unfinished reservation blocks
   normal reads and further publications until resumed.

Reserve each file's `-journal`, `-wal` and `-shm` names for SQLite. Creation
refuses existing files or sidecars. Keep each file in a private local directory with
working locks and durable flushes. Apply host permissions, including Windows
ACLs. Unix creation requests mode `0600`. Both files use SQLite rollback
journals in DELETE mode with `synchronous=EXTRA` and atomic transactions
across attached databases. Store the checkpoint outside the backup's rollback
domain. Its contents include the public pin, network, version, record hash
and any reserved digest. The backup holds the latest signed ciphertext and,
during a write, the proposed ciphertext. The files are paired at creation.
SQLite metadata remains visible and old pages may survive.

Missing, damaged or mismatched files require recovery from trusted storage.
Never initialize an existing network again. Simultaneous rollback of both
files defeats detection. The owner host, its storage and the single writer
configuration are trusted. A cloned owner, an independently created pair or
direct use of the low-level signer can create forks. Prevent these externally.

## Deliver and restore service

Create each volatile `Mirror` with its independently pinned network and public
key. Authenticate the transport and obtain the latest `Head` independently
from the owner. Never derive that trusted value from the delivered record or
a mirror's local view.

1. `receive(bytes)` verifies the signature and the immediate parent. An exact
   duplicate is idempotent. Stale versions, conflicting records and gaps fail.
   For a gap, `catch_up(bytes, trusted)` accepts a newer full snapshot matching
   the exact trusted head. It cannot prove the omitted history.
2. `confirm_current(trusted)` checks the delivered version and hash. Report
   successful host application with `mark_applied(head)`, then successful
   post-apply checks with `mark_verified(head)`.
3. Require `is_ready(trusted)` for that current head before routing. Call
   `disconnect()` on lost contact or failed application or checks. Discard
   callbacks from the old session. A new snapshot or restart also clears
   readiness. After restart use fresh owner confirmation before serving.

The caller handles stream setup, persistence on the relay, application, health
checks and routing. A mirror stores no signing or decryption keys. A delivery
receipt confirms only in-memory acceptance of that signed record.

## Direct and forwarded delivery

Provision `delivery::Credentials` on each side with the network, signing
public key, nonzero generation, private CA root certificate, local leaf-first
chain and TLS key, exact peer leaf and expected peer name. Give every node
a distinct key and pin. Protect the current generation outside the library.
On rotation, retire old endpoints, increment the generation and redistribute
trust. Both routes require fresh mutual TLS 1.3 with ALPN `waymesh-owner/1`.

Call `Sender::new(credentials)?.deliver(&mut owner, dial)` on the owner and
`Receiver::new(credentials)?.receive(&mut staged, stream)` on the mirror.
The host supplies connected Tokio streams. Map `Route::Direct` and
`Route::Relayed` to pre-approved paths to this mirror. A forwarder only
copies bytes. Each attempt has a ten-second I/O deadline including dialing.
Only a transport failure or timeout allows one relayed retry. Serialize
publications during delivery. SQLite reads are synchronous.

Each attempt reads `Owner::latest()` after authentication and sends a fresh
`Owner::head()` separately for catch-up. A receipt identifies the mirror by
SHA-256 of its leaf and names the exact head. Lost replies can leave a copy
on the mirror. Retrying the same record preserves readiness. Stage newer
images separately while the previous head remains authorized to serve.
Switch only after application and live checks. A failed update alone says
nothing about the health of the serving tunnel.
