# Apple clients

- Keep iPhone and Mac behavior aligned. Update English and Russian copy together.
- Store only validated profiles in the shared, device-only Keychain. Keep secrets
  out of logs, preferences, provider configuration, URLs and fixtures.
- Use public packet flow APIs. Preserve packet boundaries, descriptor ownership
  and the single-session lifecycle across the Rust boundary.
- Run the unsigned builds and hostless tests in the Apple workflow. Never activate
  a tunnel, sign an app or upload a profile in CI.
