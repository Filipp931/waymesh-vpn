# Embedded network engine

- Keep the pinned Sail dependency and its root patches aligned. Use its in-process APIs only. Build configurations from typed, validated inputs. Do not expose a generic JSON, plugin, listener or remote management interface.
- Keep server egress deny-by-default for every destination, including later UDP datagrams. Probes never open an upstream socket. Never log the wire format, keys, UUIDs or raw engine errors.
- Test only isolated loopback and in-memory IP packets. Keep the operating system, adapters, DNS, routes and firewall untouched.
