# Replication

- Keep policy and authorization metadata deterministic. Keep host secrets, live
  sessions, credentials, clocks and network I/O outside the state machine.
- Require the network UUID and expected version at application time. Preserve
  every revocation through replay, fencing and snapshot recovery.
- One or two nodes require an externally fenced writer. Never promote on a timeout.
  Three or more voters must apply only committed entries from the Raft library.
- Keep the in-process Raft driver separate from the test transport. Use logical
  ticks, partitions and replay tests. Never use live hosts or wall-clock sleeps.
- Test primary snapshot recovery separately from volatile Raft log replay.
- Run `cargo test --locked -p waymesh-replication` and
  `cargo clippy --locked -p waymesh-replication --all-targets -- -D warnings`.
