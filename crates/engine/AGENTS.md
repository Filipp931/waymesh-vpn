# Embedded network engine

- Keep the pinned Sail dependency and its root patches aligned. Use its in-process APIs only. Build configurations from typed, validated inputs. Do not expose a generic JSON, plugin, listener or remote management interface.
- Keep server egress deny-by-default for every destination, including later UDP datagrams. Probes never open an upstream socket. Never log the wire format, keys, UUIDs or raw engine errors.
- Test only isolated loopback and in-memory IP packets. Keep the operating system, adapters, DNS, routes and firewall untouched.
- Preserve the original serialized VLESS bytes. Keep the outer listener transport separate from inner datagram support. Require TCP and UDP application round trips and a negative authentication check before adding a managed pair.
- Keep HTTP and SOCKS datagrams inside the authenticated tunnel. Never configure a remote fallback server, a second UDP relay or an unverified TLS channel.
- Keep WireGuard in userspace with one peer per instance. Pin the client's outer socket to the relay, reject peer-initiated sessions on the client, and check the device's key and inner source IPv4 on the relay.
