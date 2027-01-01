# Migration

- Keep coordination deterministic. Supply authenticated events and provisioned
  node identities from outside this crate. Use synthetic fixtures only.
- Keep existing flows pinned. Test revocation, stale reports, rollback, source
  loss and emergency retirement without timers or sockets.
- Compare full targets for new routes and physical identities for pinned
  sessions. Keep signed directory checks in the distribution crate.
- Run `cargo test --locked -p waymesh-migration` and
  `cargo clippy --locked -p waymesh-migration --all-targets -- -D warnings`.
