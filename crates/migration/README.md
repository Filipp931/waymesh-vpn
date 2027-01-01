# Waymesh migration

`waymesh-migration` coordinates a change of physical server behind one stable
policy `Channel.node`. Each device can switch at a different time. Existing
sessions keep their original binding until the caller closes them.

Run the deterministic example from the workspace root.

```sh
cargo run --locked -p waymesh-migration --example replace
cargo test --locked -p waymesh-migration
```

The example supplies synthetic events. This in-memory library opens no sockets,
publishes no files and manages no keys. The caller must enforce every decision
in the data plane. A live TCP stream cannot survive loss of its server here.

## Integration contract

1. Start one serialized coordinator per network UUID and logical server. Supply
   the complete set of approved devices using that server, including offline
   devices. Bootstrap assumes a verified deployment and no untracked sessions.
   A grant binds the device UUID to its exact group and access revision. The
   policy adapter must first authorize this server for that group.
2. Provision the replacement externally, authenticate its public identity and
   install credentials for exactly the live grants. Pass the identity fingerprint
   and that complete grant set to `plan`. A second concurrent plan, reused
   identity, empty set or conflicting grant fails without changing state.
3. Publish the new generation through the update service. Call `publish` per
   device and correlate its ticket with authenticated acknowledgements. Report
   `Downloaded` and `Applied` separately. Keep the old path available while
   applying the candidate. Only report `PathVerified` after a successful
   data-plane exchange through that candidate, with its observed identity.
   A mismatched identity records `Failed`. A failed attempt can be published
   again with a fresh ticket. Late acknowledgements cannot finish the retry.
4. Reserve each new connection with `open` and use only its returned target.
   Keep the binding with the stream and `close` it on dial failure or stream
   completion. Deny a connection if no verified route is available. There is
   no direct-network fallback.
5. Check `impact` before retiring the previous identity. Its device list covers
   routes on older generations. Its session list covers streams on the retiring
   identity. Graceful retirement requires both lists to be empty.

For signed directories, use the [handover adapter](../distribution/src/handover.rs)
to bind the initial route, probe applied tickets and reserve new connections.
It checks the current signed address, identity, generation and grant scope.
The host authenticates the peer and device and enforces revocation.

Every mutation checks the expected coordinator revision. Re-read state on a
conflict before deciding whether to retry. The revision counts accepted
operations, the target generation counts deployments, and the publication
number distinguishes per-device attempts. A signed directory may have its
own version sequence.

## Recovery

- An offline device cannot download or open flows. Losing the update source
  alone still permits the verified route and completion of an already
  downloaded profile. Neither condition expires a dependency on the old node.
- While both identities are available, `rollback` targets the previous one
  in a newer generation. Reissue tickets and probe again even for devices
  that never switched. If generation 3 restores the identity from generation
  1, streams on that identity survive. A generation 1 route cannot open a
  new flow once its signed directory entry disappears.
- For a hard outage of the previous node, use explicit emergency retirement.
  Terminate only the returned sessions. Block new flows on every stale route
  until the device verifies the latest generation. For loss of the replacement,
  roll back first so the failed identity becomes the one to retire.
- On access withdrawal, `revoke` permanently excludes that grant, including
  during rollback. Terminate the returned bindings and remove credentials on
  **both** servers. Reconcile group or access changes outside this fixed cohort.
  Stop admitting flows if authorization is uncertain.

The caller owns durable event ordering, restart reconciliation and fencing.
Never bootstrap over an existing migration with outstanding sessions, tickets
or revocations. The coordinator cannot independently authenticate inputs,
detect missing devices or observe whether a server really stopped.
