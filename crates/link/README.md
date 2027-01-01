# Waymesh link

An owner endpoint holds a numeric IPv4 address, an unprivileged port, a
Shadowsocks 2022 method and a random key. Generate a fresh key per relay
with `Endpoint::generate_with_method`.

| Method | Key bytes | Padded base64 characters |
| --- | ---: | ---: |
| `2022-blake3-aes-256-gcm` (default) | 32 | 44 |
| `2022-blake3-aes-128-gcm` | 16 | 24 |
| `2022-blake3-chacha20-poly1305` | 32 | 44 |

The private relay JSON contains `port`, `key` and an optional `method`.
The default keeps the original two fields in their original order so its
configuration digest stays unchanged. Unknown methods, invalid padding,
wrong lengths and all-zero keys fail validation. Keep both the file and
library configuration out of command lines and logs.

`Endpoint::probe` requires separate fresh, authenticated TCP and UDP echoes
within five seconds. The relay handles `192.0.2.1:1` internally.
A successful probe establishes reachability and shared credentials. Internet
egress, DNS, TUN capture and system routing need independent checks.
