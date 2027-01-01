# Owner relay

- Keep one authenticated TCP and UDP port. Deny hostnames and non-public destinations before egress.
- Use the shared link configuration and upstream Shadowsocks protocol. Never log keys or traffic.
- Use offline Docker and synthetic loopback fixtures for tests. Keep test exceptions out of the binary.
- Exercise authenticated probes and TCP and UDP forwarding for every supported method.
- Keep `TCP_NODELAY` on both TCP legs. Assert the options on connected sockets in tests. Avoid timing thresholds.
