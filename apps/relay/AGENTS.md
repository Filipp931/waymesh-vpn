# Owner relay

- Use one external port. Shadowsocks needs TCP and UDP. A direct engine pair uses only `Protocol::transport()`. Deny hostnames and non-public destinations before egress.
- Keep waymesh-link for SS2022 and waymesh-engine for direct TLS and userspace WireGuard pairs. Never log keys, raw engine errors or traffic.
- Use offline Docker and synthetic loopback fixtures for tests. Keep test exceptions out of the binary.
- Exercise authenticated probes and TCP and UDP forwarding for every supported method.
- Keep --probe-only restricted to a direct config from stdin, its exact
  unprivileged port and the private challenge address. Never enable egress.
  Test both transports and immediate reuse by a permanent relay. Use only
  `Egress::ProbesOnly` for every engine trial and await engine shutdown.
- Keep `TCP_NODELAY` on both TCP legs. Assert the options on connected sockets in tests. Avoid timing thresholds.
- Retry pending SS2022 writes with unchanged buffers. Test both directions under backpressure and after a half-close.
- An entry may contact only its configured exit. Send both probes through the exit. Never fall back to direct egress.
- Check the exit's source restriction before creating sessions. Strip and validate TCP metadata before connecting. Keep UDP identifiers and replay windows independent on each leg.
- Validate the inter-relay request and reply headers for both transports.
  Reject ordinary direct traffic at an exit, including probes.
