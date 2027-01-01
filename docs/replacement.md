# Replace a VPS behind a stable route

To replace server A with B, keep the policy's `Channel.node` (for example,
`entry`) fixed. Publish B's address, identity and generation under that name.
Devices can discover B without manual route edits. Existing TCP sessions stay
on A. Replacing an exit can change the public IP seen on new connections.

This is an integration guide. The [console](../apps/vpn/README.md) can
provision a relay and connect a Windows PC. Its route simulator is separate.
Automated replacement requires a host to publish updates, poll mirrors,
control Sail and persist rollout state.

## How devices find B

Use **HTTPS mirrors** reachable even when A is down and all other devices
are asleep. At enrollment, give each device the network UUID, group, issuer's
Ed25519 public key, a fresh trusted directory checkpoint and at least two
independently operated mirror URLs through an authenticated channel. Pin the
issuer and initial URLs. HTTPS uses standard WebPKI certificate validation.

The publisher signs one [directory](../crates/distribution/README.md) per
network and group. Serve identical bytes on each mirror. Renew before
expiry (at most seven days). Keep device records, credentials and signing
keys off the mirrors. Possession of a signed directory grants no access.

On startup, reconnect and before expiry, call `Cache::refresh_https`. One
valid response suffices. The cache checks the signature, scope, validity
period, version and endpoint generations. Use a trusted clock. Save `trust()`
in rollback-resistant storage after every attempt, separately from the
snapshot. A signed conflict blocks that version. If an earlier refresh accepted
the first copy, its generation history survives. Recover with a higher directory
version and a strictly newer generation for the affected endpoint.

Keep an old mirror serving fresh directories during mirror rotation. A device
offline throughout a change can catch up via a known mirror with a fresh copy.
If all sources disappear, block new connections once the cache expires.
Restore a known mirror or securely provision fresh trust and URLs out of band.
Never reset the checkpoint to accept an older copy.

A peer could relay unchanged signed bytes to `Cache::accept`. This optional
transport is unimplemented. A peer can withhold updates, see public directory
contents and learn who connects when. It adds no signing or approval authority
and requires a reachable peer with a fresh copy.

## Planned switch

1. **Operator.** Keep A online. Provision B with a distinct identity and
   credentials for exactly the authorized devices, including offline ones.
   Deliver credentials separately over an authenticated private channel.
   Check group policy and grants against the current access revision. Use one
   [coordinator](../crates/migration/README.md) per network and logical node.
2. **Publisher.** Plan B and publish a higher directory version with A active
   and B as the next generation. Issue a separate delivery ticket per device.
   Record authenticated `Downloaded` and `Applied` reports for that attempt.
3. **Device and host.** [Probe B](../crates/distribution/src/handover.rs)
   at its signed address. Authenticate the expected identity and require a
   successful application request and response. Only then mark the path
   verified and use B for new connections. A failed probe leaves A in service
   while valid. Republish after `Error::Unverified` marks the attempt failed.
   If a directory or revision conflict leaves it `Applied`, refresh state
   and probe again or report `Event::Failed` before republishing.
4. **Host.** Recheck authorization and the current directory on each open,
   authenticate the selected endpoint and track the session until it closes.
   On revocation, block new opens, close the returned sessions and remove
   credentials from both servers. Console revocation alone blocks profile
   requests. The host must enforce it on live traffic.
5. **Operator.** Wait for both `impact()` lists to empty. An offline device
   still on A or a single open A stream blocks graceful retirement. Retire A,
   promote the exact B endpoint in a newer directory and decommission A.

**If B fails**, roll back while A is available. Publish A as a newer
generation and repeat verification. Preserve revocations. **If A dies**,
emergency retirement identifies lost sessions and affected devices. Those
streams break. Applications must reconnect. Deny new connections until a
verified path is available. Never fall back to a direct connection.

## Check locally

From the repository root, use the [native toolchain](../README.md#run-locally)
and Docker with Linux containers.
The Docker build needs network access for setup. Sail tests run on loopback.

```sh
cargo run --locked -p waymesh-migration --example replace
cargo test --locked -p waymesh-migration -p waymesh-distribution
docker build --platform linux/amd64 --progress plain -f engines/sail/Dockerfile.test .
```

| Check | Expected result |
| --- | --- |
| Example, synthetic events | Downloaded and applied stay on generation 1. Verified selects 2. One old session must close. |
| Coordinator, in memory | An offline device delays retirement. A retry rejects stale reports. Rollback preserves revocations. |
| Directory, local HTTPS and signed fixtures | A backup mirror works alone. The cache rejects expired or altered updates and blocks signed conflicts. |
| [Handover, synthetic probes](../crates/distribution/tests/handover.rs) | A handshake alone, the wrong peer or revocation during a probe prevents the switch. |
| [Sail, real loopback TCP](../engines/sail/README.md#replacing-a-server-with-open-tcp-connections) | A wrong key keeps traffic on A. Verified B carries new streams. Forced shutdown breaks the A stream while B keeps working. |

These are separate checks. Sail tests inject delivery events. No test here
performs a remote VPS rollout or transfers a live TCP stream between servers.
