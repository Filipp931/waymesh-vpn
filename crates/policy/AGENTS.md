# Policy crate

Keep evaluation deterministic and portable. The caller authenticates the group,
owns connection state, supplies fresh device measurements and applies decisions
to the tunnel. Keep network I/O, credentials, clocks and OS integration outside
this crate.

- Validate the entire policy revision. Keep channel IDs, engine tags and canonical
  VPS identifiers stable. Advance the revision whenever configuration changes.
- Restrict every hop to the selected group, its enabled members and explicit
  edges. Health can remove candidates but cannot grant access. Require a complete
  path without repeated nodes. Never fall back to a direct connection.
- Recheck bound paths on every evaluation. Deny an unusable binding and let the
  caller request a new connection explicitly.
- Keep `examples/route.json` synthetic. Cover group isolation, tier selection,
  failed links, invalid inputs and binding behavior with deterministic tests.

Run `cargo test -p waymesh-policy` and
`cargo clippy -p waymesh-policy --all-targets -- -D warnings` from the workspace.
