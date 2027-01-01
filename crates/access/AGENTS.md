# Access store

- This crate owns local owner authentication, enrollment, live group membership, device revocation and SQLite snapshots. Keep transport, policy resolution, VPN credentials and tunnel changes outside it.
- Treat UTC time and observed IP as server inputs. IP is metadata. Require an authenticated owner for decisions and Ed25519 proof for devices. Keep previews read-only, claims atomic and revoked keys terminal.
- Persist only Argon2id password hashes and token digests. Never log passwords, tokens, private keys, signed requests or device metadata. Use private storage for the database and backups.
- Commit the profile time floor and nonce pruning together. Test upgrades, delayed workers and replays with injected time and independent connections.
- Require the external network, exact checkpoint and key for portable restore. Refuse existing databases and journal sidecars. Test divergent branches and recovery after revocation.
- Run `cargo test --locked -p waymesh-access` and `cargo clippy --locked -p waymesh-access --all-targets -- -D warnings` with synthetic fixtures only.
