# Signed server directories

The publisher signs one public directory per network and group. Each logical
policy node has an active address, generation and identity fingerprint, plus
an optional replacement. Discovery grants no access. Authenticate the peer
and check the current device grant separately before using a route.

1. Provision `Trust` out of band with the issuer's Ed25519 public key, network
   UUID, group, at least two independently operated HTTPS mirrors and the
   latest trusted checkpoint. Use public URLs without credentials, queries
   or fragments. Distinct hosts cannot prove independent operation.
2. Publish identical `Directory::sign` bytes on every mirror. The wire format
   is a 64-byte Ed25519 signature followed by the exact signed bytes
   `waymesh/server-directory/v1\0` and UTF-8 JSON. Increment the version on
   every change. Timestamps are Unix seconds. Lifetime is at most seven days.
3. Call `Cache::refresh_https` on Tokio. It polls 2–6 hosts concurrently with
   a six-second per-request timeout, a 64 KiB cap and no redirects or proxies.
   One authentic response suffices. The highest valid version wins. Its
   signed URL list replaces the old one for future requests. Keep an old
   mirror serving updates during a rollover so offline devices can catch up.
4. Save `trust()` in rollback-resistant storage after every attempt, including
   forks, before using the result. Store `snapshot()` separately. On restart
   construct `Cache::new` from trusted state and recheck snapshot bytes via
   `accept`. Check `current(now)` before use. Offline use ends at expiry.
   A same-version signed fork restores the previous mirrors and blocks that
   version until a newer valid release arrives.

Each directory contains 1–128 logical nodes. The checkpoint remembers up to
512 distinct IDs across releases, including temporarily removed nodes. An
endpoint generation binds one address and fingerprint. Promote the exact
candidate or publish a newer generation. Rolling back to a former identity
also requires a new generation.

The [handover adapter](src/handover.rs) checks each client's grant against
its signed network, group and server. Supply authenticated data-path probe
results and verify the current directory and grant before opening a session.
The directory version and per-device delivery attempt are independent.

A trusted clock and independent checkpoint are required. A mirror can suppress
updates. This library cannot detect an unseen fork or a rollback of both the
trusted state and cache. It does not publish to mirrors, provision servers,
change routes or move connections. HTTPS uses rustls with WebPKI roots and
the ring provider for conventional TLS. This configuration has no hybrid
post-quantum key exchange.
