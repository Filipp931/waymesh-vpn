# Direct channel trials

Run trials on a VPS you control. Compare the entire SSH fingerprint against
an independent source first. Disconnect the desktop tunnel. All operations
below require the local owner's session. Every POST takes `server`,
`ssh_port`, `fingerprint` and either `password` or `private_key`. The console
does not save the SSH login. Only a build with the Linux relay can start a
trial. Recovery also works without the embedded binary.

## Choosing ports

In the wizard, save the direct setup and call `POST /api/vps/preflight` with
its port list. Include the subset of direct desktop VLESS ports in
`vless_ports`. Use free declared or suggested ports. Select up to four
distinct desktop methods, the three Shadowsocks 2022 ciphers and
`vless-tls`. Device trials support only the three ciphers. Several methods
may use one port in sequence. Each trial repeats the inventory for the
saved list. For a declared port it checks the selected method. A suggested
port must still be present. When a wizard includes Shadowsocks, suggestions
must remain free for both TCP and UDP even when testing VLESS.

In Pro, save the confirmed host. Pass `pro` with the current `version` and
`host_id` on each request. `POST /api/vps/trial-options` also takes a starting
`port` and an optional `method`. It returns a preflight report with that port in `ports` and up to
five free alternatives in `suggested`. These come from a local socket
inventory over SSH. Manual choices are allowed. Use one to six distinct
port and method pairs on the same host.

Ports must be at least 1024. Exclude SSH sockets, saved installations, other
wizard reservations, unfinished batches and dedicated hops. Use only a
`free` port without a `restricted` firewall report. An `unknown` firewall
result gives no assurance that either transport can reach the VPS.

Shadowsocks needs both inbound TCP and UDP. A VLESS trial uses TLS 1.3
on one TCP listener, including for XUDP. Use `method: "vless-tls"` in
trial options to request TCP-only suggestions. Omitting the method keeps
the Shadowsocks inventory. An inventory covering both methods suggests
ports free for both protocols.

## Running a comparison

Send `POST /api/vps/trial` with the common login fields, exactly one of
`setup_id` or `pro`, the selected `channels` array of `{port, method}` pairs,
and the zero-based `index` into that array. Each request runs only that row.
The server checks the owner, current plan, pin and reservations under the
VPS operation lock. It repeats the pinned inventory and rechecks the owner
before dispatch. One expiring unit serves only authenticated probe traffic.

Each successful HTTP response has `cleanup_confirmed` and one row in
`results`. The row contains `id`, `port`, `method`, `cleanup_confirmed`,
`tcp_ms`, `udp_ms` and `median_ms`. For VLESS, `udp_ms` measures the XUDP
challenge over TLS. Each transport needs three successes.
The combined score is the median of the slower time in each paired round.
Missing measurements are null. Rank only fully measured rows with
confirmed cleanup by ascending combined score. Use TCP, then UDP, then
selection order to break ties.

Wait for confirmed cleanup before submitting the next index. Stop on any
HTTP error, lost response, uncertain cleanup, cancellation or page exit.
A dispatched attempt retains the lock through cleanup. No later index
runs automatically. Recheck `GET /api/vps` before retrying.

## Recovery and installation

Before any remote change the console commits a fresh UUIDv4, server,
SSH port, fingerprint, trial port and whether the trial uses TCP alone.
`GET /api/vps` exposes the identity and port fields
as `trial_pending` rows, including after a restart or a forgotten plan.
While `busy` is true the attempt may still be running. An uncertain cleanup
keeps that host blocked even after the transient service's timeout.
This includes using an entry that would send traffic through that exit.

Send `POST /api/vps/trial-cleanup` with the row's `id`, matching target
fields and a fresh login. Only verified absence clears the row and
returns `{"ok":true,"cleanup_confirmed":true}`. A failed retry keeps the row.
No retry uploads a binary or starts another trial.

The retry checks the saved port even if systemd has already collected the
unit. Shadowsocks requires both the TCP and UDP listeners to be absent.
VLESS checks only TCP. For an older receipt without a recorded transport,
the console requires both unless the exact unit still identifies VLESS.
If another service now listens there, the retry leaves it alone and keeps
the host blocked. Inspect the listener before trying again. A TCP socket in
`TIME_WAIT` does not prevent cleanup confirmation. The inventory can still
report that port busy until the socket expires.

Keep one method per permanent port. If the selection changed, submit
`/api/vps/save-plan` with the original `setup_id` as `replace_id` and use the
returned ID for the new setup. Multiple desktop channels require `batch`
true and `device` false. In Pro, edit and save the desired channels and
group, then review the new version. Installation and connection remain
separate owner actions.
