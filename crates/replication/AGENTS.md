# Replication

- Keep policy and authorization metadata deterministic. Keep host secrets, live
  sessions, credentials, clocks and network I/O outside the state machine.
- Require the network UUID and expected version at application time. Preserve
  every revocation through replay, fencing and snapshot recovery.
- One or two nodes require an externally fenced writer. Never promote on a timeout.
  Three or more voters must apply only committed entries from the Raft library.
- Keep Raft independent of TLS and sockets. Use logical ticks, partitions and
  replay tests. Test TLS with ephemeral identities and memory streams or
  isolated Linux loopback. Never use live hosts or wall-clock sleeps.
- Bind authenticated channels to the exact network, owner, voter pins and
  generation. Keep raw frame decoding private. Reject unbound envelopes after
  endpoint setup and retain the independent generation across restarts.
- Keep owner signing and encryption keys off voters. Verify signed records
  before forwarding, committing and replaying them. Never trust a local view
  as proof of quorum or freshness.
- Test primary snapshot recovery separately from volatile Raft log replay.
- Run `cargo test --locked -p waymesh-replication` and
  `cargo clippy --locked -p waymesh-replication --all-targets -- -D warnings`.
- In single-owner mode count no relay votes. Keep the protected checkpoint
  separate from the encrypted owner backup. Reserve before signing and verify
  the committed head before release. Reset mirror readiness on disconnection.
- Keep owner delivery on fresh end-to-end TLS over pre-approved streams.
  Bind both leaves and the signing scope. A failed transfer or duplicate
  must preserve the serving path. Stage new images separately and test lost
  receipts without treating delivery as application or channel health.
