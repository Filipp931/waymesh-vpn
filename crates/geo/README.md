# GeoRU

This index matches IPv4 allocations and assignments whose **holder** is
registered in RU at RIPE NCC. The [RIR format, section 3.3](https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt)
explains why this cannot establish the location of a server or user.
Other registries and IPv6 are outside its scope. The library never changes routes.

`GeoRu::contains` searches sorted inclusive intervals without allocating.
Check `is_fresh(now)` and enforce relay, resolver and control exceptions at
each decision. Decode frames only after authenticating the sender.
`GeoStore::load` can return an expired snapshot for status display.

## Desktop refresh

With the `desktop` feature, `GeoStore::refresh` requests the daily
[RIPE NCC release](https://ftp.ripe.net/pub/stats/ripencc/) and its
[APNIC mirror](https://ftp.apnic.net/stats/ripe-ncc/) over HTTPS. Both
origins serve `delegated-ripencc-latest`. No token is required. Each sees the
requester's egress IP. Requests use bundled WebPKI roots, no proxies,
redirects or decompression, a 30 second timeout and a 16 MiB limit per copy.

A new release must match byte for byte. Conditional requests use each origin's
ETag. A 304 reuses its previous SHA-256 digest and never extends the 72 hour
deadline measured from the release cutoff. Mirror lag can delay an update.
Both copies originate at RIPE NCC. HTTPS authenticates each host. The files
lack a publisher signature, and agreement cannot detect an error or compromise
at the publisher.

The parser checks the RIPE v2 header, dates, record counts, allocation status
and IPv4 overlap before merging adjacent RU intervals. It rejects
[IANA special-use ranges](https://www.iana.org/assignments/iana-ipv4-special-registry/),
multicast, intervals larger than 2²⁰ addresses, and releases outside 2,048–16,384
intervals or 32–56 million addresses. Older versions, differing bytes at the
same version and additions plus removals above 2% of previous coverage fail
closed. These application limits can also reject legitimate changes.

## Registration hints

When both mirrors return identical complete releases and the GeoRU update
succeeds, the desktop updater also saves public IPv4 registration codes
in `registry.cache`. This optional file has its own format and HMAC bound
to the release digest. The routing cache and worker frame remain unchanged.
An interrupted or failed write cannot authorize routes. A stale, damaged,
missing or mismatched file supplies no additional labels. An older RU-only
cache can still supply an RU label until its original expiry.

The Pro board reads this metadata in memory. A lookup never sends the VPS
address to a registry or starts an update. A 304 response can leave the
additional codes unavailable until the next complete release. The reported
code describes the resource holder at registration. It is an editable hint
and cannot prove a server's location or influence route selection.

## Recovery

Use a dedicated subdirectory inside the owner's private data directory.
Unix uses mode 0700 for the directory and 0600 for files. Windows inherits
the parent ACL. One writer holds a file lock, flushes a temporary file and
atomically replaces `ru.cache`. Failed downloads and validation leave the
previous snapshot available until its original deadline.

The running console passes its last validated snapshot to
`GeoStore::refresh_after`. If the files disappear or change between checks,
both sources must return full releases. Rollback and coverage limits still
apply against the in-memory version. If a changed cache is detected during
download the update stops before publishing.

The random key in `cache.key` authenticates the local cache with HMAC-SHA256.
A user who controls the directory can replace both files or restore an older
pair. On integrity failure, stop the console, investigate the directory and
restore a trusted pair. Moving the entire cache aside and fetching both
copies again resets the local version history. Never import an arbitrary IP
list or use an expired snapshot to authorize a bypass.

Run `cargo test --frozen -p waymesh-geo --all-features` with dependencies
already cached. Tests use synthetic data and loopback TLS only.
