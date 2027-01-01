# Continuous integration

- Use read-only repository permissions and disable checkout credential persistence. Pin actions to verified commit SHAs. Keep CI independent of secrets and deployment credentials.
- Keep Rust checks on Linux, macOS and Windows. Run Linux workspace checks in the allowlisted Docker build with networking disabled after dependency fetch. Exercise the release container on isolated loopback and run browser tests against the embedded console with the Linux relay.
- Keep the [Windows package](../docs/packaging.md) restricted to pushes to main. Transfer the verified amd64 relay by artifact ID from the same run. Pin Wintun, validate its Authenticode signature and preserve the upstream license verbatim. Check both embedded payloads before upload.
- Use only synthetic fixtures. The packaged executable may run with `--version` only. Never invoke UAC, load a driver, configure networking, contact a VPS, publish a release or upload any credentials. Keep the executable, checksums and dependency notices together.
- Check the [Sail workspace](../engines/sail/README.md) separately on Linux amd64. Keep its Docker context allowlisted, fetch locked dependencies before compilation, and run builds and tests as a non-root user with external networking disabled. Check both library and test features.
- Keep Sail out of console builds. Do not publish images, binaries or build caches from the Sail job. Redistribution requires a separate license and provenance review.
- Keep workflows here, packaging and license helpers in [scripts/ci/](../scripts/ci/) and the Linux image smoke test in [tests/smoke/](../tests/smoke/). Validate workflow edits with `actionlint`. Run the smoke test from the repository root as documented in [README.md](../README.md#docker-smoke-test).
