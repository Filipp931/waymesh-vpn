# Waymesh workspace

- Read the nearest module instructions before editing. Keep the console, access store, policy evaluator and replication library independently testable.
- Keep the owner API on loopback. Routes and Access simulate policy and manage membership. Only explicit owner actions in VPN can deploy a relay or connect a Windows tunnel. Report worker readiness and confirmed cleanup separately from probe success.
- Keep the console unelevated. Require independent SSH fingerprint confirmation before authentication and explicit Windows consent per connection. Never export desktop keys. Treat every `.waymesh` file as a private bearer credential.
- Use synthetic fixtures only. Never invoke UAC, load drivers, contact a live VPS or change host networking for tests. Keep credentials, profiles, deployment details, device data, backups, logs and screenshots outside the repository. Review untracked files before staging.
- Keep `Cargo.lock` current and use Rust 1.96.0. Run the formatting, Clippy and test commands in [README.md](README.md). Rebuild the binary and run the browser tests for console changes.
- Keep the Docker context restricted to explicit build inputs. Update `.dockerignore` for newly required sources and run the Docker smoke test after packaging changes.
