# Windows tunnel

- Keep the data path in Rust. Use only a signed, pinned Wintun DLL from the protected installation. Never search arbitrary working directories or PATH.
- Use numeric IPv4 endpoints and a synthetic route table for tests. Keep real adapters, drivers, DNS, routes and filters out of CI and developer machine tests.
- Reject ambiguous routing before activation. Never replace a foreign route. Test partial activation, cancellation and ownership checks before teardown.
- Keep exactly one proxy in the pinned balancer. Empty enables bypass and multiple entries enable external probes. Test both cloned handles on replacement. Never drop filters or leases during relay failover.
- Preserve `TCP_NODELAY` on the encrypted TCP connection to the selected relay. Verify it after balancer replacement without timing thresholds.
- Reserve a separate TUN UDP probe source per channel before activation. Test returning to a previous channel with existing UDP associations. Prioritize shutdown and lease renewal under continuous traffic.
- Scope every physical exception to a validated relay IPv4, its own TCP and UDP ports and the original interface. Never combine ports across relay hosts.
- Do not log addresses, credentials or packet contents. Return bounded error categories.
- Run `cargo test --locked -p waymesh-tunnel` and `cargo clippy --locked -p waymesh-tunnel --all-targets -- -D warnings`. Check the Windows target as well.
