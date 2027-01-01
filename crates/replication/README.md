# waymesh-replication

This library can replicate public routing policy and revocations or
[owner-signed encrypted snapshots](SIGNED.md). Choose the replication model
by the number of independent writers and voters. A relay that only carries
traffic need not be a voter. The console does not run this library.

## Public policy mode

The network UUID and expected configuration version must match exactly.
Each successful change increments the configuration version once. Policy
revisions advance separately. Publishing a policy validates all its routes
and preserves every currently assigned group. Reassignment requires a known
group. Revoking a device removes its assignment, even during recovery. A new
enrollment needs a fresh device UUID.

## One or two nodes

[PrimaryGroup] accepts one authenticated writer identity and epoch. The
optional standby can install verified snapshots. A partition never promotes
the standby. For replacement, disable the old writer externally, verify the
latest independently trusted checkpoint on the replacement and supply
[ExternalFence]. This assertion records the caller's responsibility. The
library cannot disable a remote process or detect a lying operator. Apply the
new epoch at every write boundary before allowing the replacement to serve.

```rust
use uuid::Uuid;
use waymesh_replication::{Change, Command, PrimaryGroup};

let network = Uuid::from_u128(42);
let device = Uuid::from_u128(77);
let mut primary = PrimaryGroup::new(network, 1, Some(2))?;
let version = primary.apply(primary.writer(), Command {
    network_id: network,
    expected_version: 0,
    change: Change::Revoke { device },
})?;
assert_eq!(version, 1);

let bytes = primary.snapshot()?;
let trusted = primary.checkpoint()?;
let restored = PrimaryGroup::recover(network, trusted, &bytes)?;
assert!(restored.configuration().is_revoked(device));
# Ok::<(), waymesh_replication::Error>(())
```

A host must durably save the exact snapshot and independently advance a
rollback-resistant checkpoint before acknowledging the change. Public policy
images use versioned JSON. [Signed images](SIGNED.md) use a separate binary
format with sequential updates. The checkpoint binds the network, version and SHA-256
digest of those bytes. Restoring an old checkpoint alongside its old image
defeats rollback detection. If the latest checkpoint is lost, keep access
disabled until an authoritative copy can be obtained. A running replica
additionally rejects lost tombstones, policy regression and divergent images
at the same version. Never bootstrap an existing network as empty.

## Three or more voters

[quorum::Replica] drives [rmqtt-raft-core](https://docs.rs/rmqtt-raft-core/0.9.0/),
an Apache-2.0 fork of raft-rs. Membership is fixed. Give every voter the same
UUID and voter IDs. Advance logical time with `tick`, inject messages with
`receive`, and call `drain` after each event. Deliver each returned envelope to
its destination. The test harness can intentionally drop envelopes.

```rust
use uuid::Uuid;
use waymesh_replication::quorum::Replica;

let network = Uuid::from_u128(42);
let mut member = Replica::new(network, 1, &[1, 2, 3])?;
member.tick();
let events = member.drain()?;
assert!(events.applied.is_empty());
assert!(!member.is_leader());
# Ok::<(), waymesh_replication::Error>(())
```

A proposal is pending until an applied result with its exact term and index
arrives. Match both inside the same network. A concurrent change can still
fail compare-and-set at commit. A minority may retain a stale view and must
never authorize access from that view alone. The driver has no linearizable
read interface, membership changes or log compaction.
`Replica::new` is volatile. `restart` tests replay from retained memory.
The primary snapshot format cannot restore Raft hard state.

### Authenticated voter channels

Use [quorum::transport::Endpoint] on each voter before exchanging events.
The host provides a private CA root, a nonzero generation, an exact list of
`(voter ID, leaf certificate DER)` pins including itself, its certificate
chain (leaf first) and its matching private key. Use distinct keys for the CA,
the owner and every voter. Use voter certificates valid for both TLS roles
and independently trusted server names. Keep the CA
signing key off the voters. Never learn pins from an incoming connection.

1. Call `Endpoint::new(&mut replica, generation, root, pins, chain, key)`.
   The caller supplies connected Tokio streams and a runtime with timers.
   Call `connect(stream, peer_id, server_name)` on the initiator and
   `accept(stream)` on the other end. Check `peer()` before routing a channel.
2. Save the member checkpoint after each drain as described below. Forward
   each envelope with `send(&envelope)` to its destination. Pass each
   `recv()` result to `Replica::receive` and drain again. Only verified
   inbound envelopes can reach a bound replica. Use separate connections
   for independent read and write loops. Limit concurrent connections and
   queues in the host.
3. Each handshake and frame I/O operation has a ten-second deadline. Errors
   or cancellation after polling close that channel. Reconnect and let Raft
   retry. Delivery does not acknowledge a proposal.

TLS 1.3 requires client and server certificates, ALPN `waymesh-raft/1` and
fresh handshakes without resumption or early data. The peers check the
network UUID, owner key or public mode, generation, root and complete ordered
pin set inside TLS. A four-byte big-endian length bounds each protobuf frame
to 256 KiB plus 256 bytes. Voters send only elections, heartbeats, appends
and their responses. Each append holds at most one entry. Binding an endpoint
limits new public policy proposals to 256 KiB after encoding. Larger legacy
entries can still replay locally. Migrate such logs before enabling transport.

On key or certificate replacement, stop and fence the old instances, discard
old channels and queued traffic, and distribute the new roster at a higher
generation. Before changing the binding on a running replica, drain pending
events, save its checkpoint and discard outgoing messages. The replica refuses
to relabel pending work and rejects old bindings across `restart`.
After `reopen`, restore the latest independently protected generation and
pins before traffic. The journal does not store them. Changing voter IDs is
unsupported. Raft assumes trusted voters that can crash or disconnect. A
compromised voter can still lie about the log or its votes.

### Durable members and offline migration

Use one local file per voter in a directory restricted to the service
account. Protect the parent and its journal files with host permissions
(including Windows ACLs). On Unix, `create` requests mode `0600` for the
database. Creation refuses existing files or SQLite sidecars.
`reopen` requires the original network UUID, voter ID, fixed voter set and
the latest independently protected [quorum::MemberCheckpoint] for that voter.

```rust
use uuid::Uuid;
use waymesh_replication::quorum::Replica;

let dir = tempfile::tempdir()?;
let path = dir.path().join("voter-1.sqlite");
let network = Uuid::from_u128(42);
let voters = &[1, 2, 3];
let member = Replica::create(&path, network, 1, voters)?;
let trusted = member.checkpoint().unwrap(); // held in memory only for this example
drop(member);
let recovered = Replica::reopen(&path, network, 1, voters, trusted)?;
assert_eq!(recovered.configuration().version(), 0);
# Ok::<(), Box<dyn std::error::Error>>(())
```

1. Save each checkpoint on creation and after every successful `drain`
   before forwarding messages or reporting results. The host must provide
   independent, rollback-resistant storage for these values. Stop on any
   error. A failed drain suppresses events and disables that replica.
2. To move a member, stop and fence the old instance, close its database
   cleanly and transfer the file using a trusted channel. Retrieve the latest
   checkpoint separately. Never run two copies with the same voter ID.
3. Use `reopen` on the destination. It verifies the journal chain, including
   the trusted checkpoint, restores term, vote and log, and applies only the
   committed prefix. Replayed results are discarded. Keep access disabled if
   any required file or checkpoint is missing, mismatched or behind. Never
   recreate an existing member from an empty file.

One SQLite insert atomically saves the Raft hard state and any replacement
suffix before messages leave the driver. A later commit index from
`LightReady` also reaches disk before its results return. Writes are
synchronous with SQLite's rollback journal, `synchronous=EXTRA` and an
exclusive lock held until close. This assumes a local filesystem with
working locks and durable flushes. Files are unencrypted. Disk usage and
replay time grow with all batches, including superseded suffixes. The
current log is also held in memory.

An unobserved local write can survive a crash before the host advances its
checkpoint. Recovery accepts a valid extension of the witnessed prefix.
The SHA-256 chain detects corruption and rollback behind that prefix.
It cannot authenticate new batches or detect rollback of the checkpoint
alongside the database. Only reopen trusted files. A recovered member can
still lag the quorum. These local checks provide no freshness proof or high
availability on a single host.

The policy schema accepts public routing metadata. Keep all secrets, tokens,
private keys and connection URLs outside the schema, including its names
and labels. The host must authenticate admin requests and enforce revocations
on live tunnels.

## Verification

Run `cargo test --locked -p waymesh-replication` and
`cargo clippy --locked -p waymesh-replication --all-targets -- -D warnings`.
The Raft tests drive logical ticks and FIFO message delivery without sleeping.
They cover majority failover, overwritten minority writes, catch-up, replay,
concurrent proposals and membership isolation. A three-voter test publishes a
policy, assigns a device and revokes it. After each member replays its own
in-memory log, its configuration must match an independent primary recovered
from a checked snapshot. The new leader also refuses reassignment of the
revoked device. Disk tests also close all three voters, copy their stores
to fresh directories, replace an orphaned proposal and verify revocation
after a second recovery. Other tests cover locking, missing and stale files,
corruption and failed writes. In-memory TLS tests use ephemeral certificates
and a paused clock for timeouts. Linux tests exercise three and five durable
voters over loopback TLS during partitions, restart and catch-up. On non-Windows build hosts the
protobuf build dependency compiles bundled C++ sources using autotools.

## One owner PC with any number of relays

Use [the single-owner workflow](OWNER.md) when one trusted PC signs updates.
It can commit locally with every relay offline. Mirrors become eligible for
traffic only after the current head, application and health are confirmed.
Raft remains optional for a separate group of management voters.
