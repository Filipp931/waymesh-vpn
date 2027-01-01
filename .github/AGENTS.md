# Continuous integration

- Use read-only repository permissions and disable checkout credential persistence. Pin actions to verified commit SHAs. Keep CI independent of secrets and deployment credentials.
- Keep Rust checks on Linux, macOS and Windows. Run the browser tests against the embedded console on Linux and exercise the release container without external networking.
- Validate workflow edits with `actionlint`. Run the smoke test from the repository root as documented in [README.md](../README.md).
