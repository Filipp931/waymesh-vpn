# Directory distribution

- Keep public directory entries free of credentials and device data.
- Use only ephemeral TLS fixtures, synthetic addresses and test keys.
- Test signature, checkpoint, expiry and mirror failures without external services.
- Run `cargo test --locked -p waymesh-distribution` and
  `cargo clippy --locked -p waymesh-distribution --all-targets -- -D warnings`.
