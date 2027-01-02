# Validating direct desktop channels on Debian

An HTTP 200 from a [trial](../apps/vpn/TRIALS.md) can contain no usable
measurement. Check the two inner challenges, the outer listener and the
cleanup receipt separately.

## Test inputs

Build both Linux targets from the same checkout at the repository root.
Record the revision, SHA-256 of both exports and the relay size. Check that
the console embeds the exported relay and reports the same `relay_bytes`.

```sh
docker build -f docker/Dockerfile --platform linux/amd64 --target console --output type=local,dest=target/qa-matrix-current .
docker build -f docker/Dockerfile --platform linux/amd64 --target relay --output type=local,dest=target/qa-matrix-current-relay .
sha256sum target/qa-matrix-current/vpn target/qa-matrix-current-relay/waymesh-relay
```

Use a disposable Debian amd64 guest in QEMU with systemd, OpenSSH, libstdc++,
an executable `/opt` and no default route. Run the console and guest in
an unprivileged Linux container with `--network none`. Map only the synthetic
SSH and test endpoints to loopback forwards. Keep an unrelated TCP and UDP
service running throughout. Compare the discovered fingerprint with the host
key from the serial console before authentication. Use temporary owner state and fresh
synthetic credentials. The test guest, address adapter and fault injection
harness are external fixtures.

## Temporary trials

Read `methods` from `GET /api/vps`. Exercise each row from a saved direct
wizard setup and a versioned Pro host. Submit one `POST /api/vps/trial` at a
time. Match the method and port. Require a fresh trial ID, numeric `tcp_ms`,
`udp_ms` and `median_ms`, two true `cleanup_confirmed` flags and an empty
`trial_pending`. Each inner measurement covers three authenticated rounds.

| Methods | External listeners | Fault to inject |
| --- | --- | --- |
| SS2022 AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305 | TCP and UDP | Interrupt each separately. Only the unaffected inner measurement should remain. |
| VLESS TLS, Trojan, VMess, AnyTLS, Sail/1, HTTP CONNECT, SOCKS5 | TCP | Interrupt TCP. Both inner measurements should disappear. |
| Hysteria 2, TUIC, WireGuard | UDP | Interrupt UDP. Both inner measurements should disappear. |

Check the guest packet trace for payload in each required direction.
For each fault, confirm that the console attempted the blocked transport,
the guest received no payload on it and the combined score is null.

Cut SSH while the transient service is listening. Expect unconfirmed cleanup
and no measurements. Restart the console and verify the same pending ID
still blocks installation and another trial. After systemd collects the unit,
bind an independent echo service to each required socket in turn. A cleanup
retry must preserve its PID and response and leave the receipt pending.
When those sockets are free, repeat `POST /api/vps/trial-cleanup` using
the original ID and a fresh login. An unrelated listener on the other
transport must survive a successful retry.

After each case, check for stray processes, services, temporary files,
private mounts and listeners inside the guest. Compare unrelated service
PIDs, echo replies, host configuration and routes with the baseline. A
TCP socket in `TIME_WAIT` can outlive the listener. Wait for residual
sockets to drain and check the full socket inventory again.

## Persistent installations

Create a separate direct Pro installation for each catalog entry. Check the
installed executable digest, listeners and authenticated probe. Follow the
[channel editing API](../apps/vpn/CHANNEL-EDIT.md) for each step.

1. Move the port and compare the entire configuration except for the port.
   Rotate the key on that port. Supply a fresh UUIDv4 where supported.
   Verify that the previous credentials fail.
2. Interrupt each required outer transport separately. Check that the
   installed probe fails and recovers after restoring the transport.
   Reject a port occupied by another process. Block the candidate during
   a port and key change and verify rollback to the original configuration.
3. Interrupt SSH before the decision and again after sending the decision
   but before receiving its acknowledgement. Restart the console. Check
   that the pending change blocks further edits and probes. Reconcile
   with the original IDs and generation, verify the live result and reject
   a duplicate reconciliation.
4. Switch to the next catalog method on the same port, wrapping the last
   entry to the first. Verify both inner probes. Reject removal with a stale
   or missing generation. Remove using the current generation, then check
   the guest for leftover files, units and sockets.

## Observed on Debian 12.14

At revision `9a52568`, the Linux amd64 console contained the exact
44,368,600-byte relay export. All 13 methods passed through both the wizard
and Pro owner API paths. Cleanup was confirmed in those 26 trials and all
16 transport failures. All 13 SSH interruptions during active trials required
and passed explicit cleanup after a restart. Separate runs covered a lost
HTTP response, a partial upload and a killed console.
Two additional comparisons ran all 13 methods in catalog order on one
port per guest. Both passed without retries. No trial sockets remained at
the final check.

Three `TIME_WAIT` sockets followed a separate Pro VLESS trial. In a
controlled check with only `TIME_WAIT` on the port, the API rejected
AES-256-GCM and VLESS as busy before upload. WireGuard succeeded.
VLESS succeeded once the sockets expired. Both interfaces showed a generic
interruption when Chromium tests injected the same busy-port response.
Check `trial_pending` first, then recheck port availability before retrying.

All 13 Pro installations passed a port move, key rotation, rejection of
the previous credentials and a method switch. Removal covered all 13
methods after the switches. Each of the 16 required transport cases passed
the failed probe, occupied port and verified rollback checks. Reconciliation
confirmed 13 reversions and 13 commits after interrupted SSH sessions.
After removal and socket expiry, both TCP and UDP could bind again without
address reuse on all 68 tested guest and port combinations.

The isolated guests used OpenSSH 9.2p1 and systemd 252.39. UFW was absent
and firewall status was `unknown`. These checks cover owner HTTP, SSH,
service lifecycles and built-in challenges. They do not establish public
network reachability, application forwarding, end-to-end browser behavior or Windows
tunnel and driver readiness.
