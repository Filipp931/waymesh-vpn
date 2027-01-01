# Continuous integration

- Use read-only repository permissions and disable checkout credential persistence. Pin actions to verified commit SHAs. Keep CI independent of secrets and deployment credentials.
- Keep Rust checks on Linux, macOS and Windows. Run the browser tests against the embedded console on Linux and exercise the release container without external networking.
- Check the [Sail workspace](../engines/sail/README.md) separately on Linux amd64. Keep its Docker context allowlisted, fetch locked dependencies before compilation, and run builds and tests as a non-root user with external networking disabled. Check both library and test features.
- Keep Sail out of console builds. Do not publish images, binaries or build caches from the Sail job. Redistribution requires a separate license and provenance review.
- Validate workflow edits with `actionlint`. Run the smoke test from the repository root as documented in [README.md](../README.md).
