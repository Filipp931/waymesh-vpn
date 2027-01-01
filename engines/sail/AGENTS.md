# Sail adapter

- Work in this independent Cargo workspace. Keep its lockfile and the four upstream patches in sync with the pinned Sail revision.
- Keep VLESS, upstream defaults and unreviewed features off. Use the embedded library only. Never fetch or spawn a proxy at runtime.
- Resolve through waymesh-policy before selecting credentials. Deny missing, ambiguous or stale inputs. Never log keys or engine JSON.
- Test with generated keys and loopback endpoints in network isolation. Keep OS routes, DNS, firewall and live services untouched.
- Keep waymesh-migration test-only. Require a server handshake and a real application response before reporting a verified replacement. Exercise both drain and forced shutdown without sleeps.
- Run the checks in README.md after changes. Keep this workspace out of release builds until integration and provenance are reviewed.
