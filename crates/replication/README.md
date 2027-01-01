# waymesh-replication

This library applies changes to a network's routing policy, device assignments
and permanent revocations. It has no sockets, timers, database or credentials.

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
rollback-resistant checkpoint before acknowledging the change. Serialization
is versioned JSON. The checkpoint binds the network, version and SHA-256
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
read interface, authenticated transport, membership changes, log compaction
or durable store. Its restart method replays only the committed prefix of a
retained in-memory log. A process exit loses that log. The primary snapshot
format cannot restore Raft hard state.

The policy schema accepts public routing metadata. Keep all secrets, tokens,
private keys and connection URLs outside the schema, including its names
and labels. This library neither authenticates callers nor terminates live
tunnels on revocation.

## Verification

Run `cargo test --locked -p waymesh-replication` and
`cargo clippy --locked -p waymesh-replication --all-targets -- -D warnings`.
The Raft tests drive logical ticks and FIFO message delivery without sleeping.
They cover majority failover, overwritten minority writes, catch-up, replay,
concurrent proposals and membership isolation. A three-voter test publishes a
policy, assigns a device and revokes it. After each member replays its own
in-memory log, its configuration must match an independent primary recovered
from a checked snapshot. The new leader also refuses reassignment of the
revoked device. On non-Windows build hosts the
protobuf build dependency compiles bundled C++ sources using autotools.
