# Windows tunnel

- Keep the data path in Rust. Use only a signed, pinned Wintun DLL from the protected installation. Never search arbitrary working directories or PATH.
- Use numeric IPv4 endpoints and a synthetic route table for tests. Keep real adapters, drivers, DNS, routes and filters out of CI and developer machine tests.
- Reject ambiguous routing before activation. Never replace a foreign route. Test partial activation, cancellation and ownership checks before teardown.
- For Shadowsocks-only pools keep exactly one proxy in the pinned balancer. Empty enables bypass and multiple entries enable external probes. Test both cloned handles on replacement.
- For any pool containing a managed Sail credential keep one Wintun adapter and use Sail's in-memory packet bridge. Start only one fixed, authenticated outbound per attachment. Never configure a direct fallback, external health target or automatic route management. Retire both pumps and await detach and stop on replacement or disconnect. Test fresh TCP and UDP over loopback after loss and across protocol switches. Never drop filters or leases during relay failover.
- Reject duplicate WireGuard peers across addresses. Probe an attached WireGuard peer through the active client only. A second socket would move its authenticated return path.
- Preserve `TCP_NODELAY` on the encrypted TCP connection to the selected relay. Verify it after balancer replacement without timing thresholds.
- Reserve a bounded set of TUN UDP probe sources per channel before activation. Never share them between channels. Test returning to a previous channel with existing UDP associations and repeated exit restarts. Keep both fresh echoes under one verification deadline. Prioritize shutdown and lease renewal under continuous traffic.
- Scope every physical exception to a validated relay IPv4, its own protocol and port and the original interface. Use the managed protocol's outer transport only. Shadowsocks uses TCP and UDP. Never combine ports across protocols or hosts.
- Do not log addresses, credentials or packet contents. Return bounded error categories.
- Run `cargo test --locked -p waymesh-tunnel` and `cargo clippy --locked -p waymesh-tunnel --all-targets -- -D warnings`. Check the Windows target as well.
