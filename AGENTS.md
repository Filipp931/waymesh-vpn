# Waymesh workspace

- Read the nearest module instructions before editing. Keep the console, access store, policy evaluator and replication library independently testable.
- Keep the owner API on loopback. Describe simulated decisions accurately. Never claim that a preview changes live traffic or that a profile establishes a tunnel.
- Use synthetic fixtures only. Keep credentials, deployment details, device data, backups, logs and screenshots outside the repository. Review untracked files before staging.
- Keep `Cargo.lock` current and use Rust 1.96.0. Run the formatting, Clippy and test commands in [README.md](README.md). Rebuild the binary and run the browser tests for console changes.
- Keep the Docker context restricted to explicit build inputs. Update `.dockerignore` for newly required sources and run the Docker smoke test after packaging changes.
