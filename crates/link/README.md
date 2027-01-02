# Waymesh link

An owner endpoint holds a numeric IPv4 address, an unprivileged port, a
Shadowsocks 2022 method and a random key. Generate a fresh key per relay
with `Endpoint::generate_with_method`.

| Method | Key bytes | Padded base64 characters |
| --- | ---: | ---: |
| `2022-blake3-aes-256-gcm` (default) | 32 | 44 |
| `2022-blake3-aes-128-gcm` | 16 | 24 |
| `2022-blake3-chacha20-poly1305` | 32 | 44 |

The private relay JSON contains `port`, `key`, an optional `method` and
an optional `route`. The direct default keeps its original two fields so its
configuration digest stays unchanged. Unknown methods, invalid padding,
wrong lengths and all-zero keys fail validation. Keep both the file and
library configuration out of command lines and logs.

For two hops, generate distinct keys on two different public IPv4 hosts.
The ciphers may differ. Call `exit.exit_config_json(entry.server)` for the
exit, with the confirmed source IP of the entry. Its `route.exit.source`
restricts incoming peers. Next, `entry.entry_config_json(&exit)` includes
the exit's `server`, `port`, `key` and optional `method` in `route.entry`.
Keep both configurations private. Only the entry needs the exit credential.
`relay_plan` validates the complete file. `relay_config` rejects routed files.

`Endpoint::probe` requires separate fresh, authenticated TCP and UDP echoes
within five seconds. A direct relay or the exit handles `192.0.2.1:1`
internally. The entry sends both challenges through its assigned exit.
A successful probe establishes reachability and shared credentials. Internet
egress, DNS, TUN capture and system routing need independent checks.

For temporary listeners, `Endpoint::measure_probe` times both challenges
independently with the same five-second budget. The TCP client closes
its write half after sending the challenge so the server can reuse its
listener port immediately. These timings include the encrypted handshake.
