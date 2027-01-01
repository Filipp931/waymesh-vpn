# Windows tunnel

- Keep the data path in Rust. Use only a signed, pinned Wintun DLL from the protected installation. Never search arbitrary working directories or PATH.
- Use numeric IPv4 endpoints and a synthetic route table for tests. Keep real adapters, drivers, DNS, routes and filters out of CI and developer machine tests.
- Reject ambiguous routing before activation. Never replace a foreign route. Test partial activation, cancellation and ownership checks before teardown.
- Do not log addresses, credentials or packet contents. Return bounded error categories.
- Run `cargo test --locked -p waymesh-tunnel` and `cargo clippy --locked -p waymesh-tunnel --all-targets -- -D warnings`. Check the Windows target as well.
