# Direct channel trials

Run trials on a VPS you control. Compare the entire SSH fingerprint against
an independent source first. Disconnect the desktop tunnel. All operations
below require the local owner's session. Every POST takes `server`,
`ssh_port`, `fingerprint` and either `password` or `private_key`. The console
does not save the SSH login. Only a build with the Linux relay can start a
trial. Recovery also works without the embedded binary.

## Choosing ports

Read `GET /api/vps` first. The desktop Auto selection uses the four
`methods` marked `auto`. These are Shadowsocks AES-256-GCM, VLESS TLS,
Hysteria 2 and WireGuard. Each attempt uploads a fresh copy of the
embedded relay. Multiply the number of selected rows by `relay_bytes` for
the expected payload, excluding SSH overhead and any later installation.
The wizard and Pro show the selection and estimated upload before starting.
With a 40 MiB relay, Auto sends up to 160 MiB and thirteen trials send
up to 520 MiB. A build with zero `relay_bytes` cannot start trials.
A separate device can compare only the three Shadowsocks 2022 ciphers.

In the wizard open **Customize tests** after checking the server. In
Pro clear **Auto** and open **Preliminary trials**. In either table,
**All methods** selects one row per desktop method, including experimental
Sail/1. This changes only the table. Check the ports and upload estimate,
then click **Test all** to start all thirteen. The same explicit action
is required if you build a thirteen-row selection manually. Uncheck rows
to compare a smaller selection. **Auto** in the table restores the
catalog defaults without starting a trial. Both presets keep one port
per method. When several rows use the same method, the primary port takes
precedence, followed by a selected backup.

In the wizard, save a direct setup and call `POST /api/vps/preflight` with
its port list. Include the [managed engine channels](README.md#multiple-channels)
as `engine_channels` with one `{port, method}` per engine port. For example,
`{"ports":[18000,18001],"engine_channels":[{"port":18001,"method":"tuic"}]}`
checks both sockets on 18000 and UDP on 18001. The older `vless_ports`
list is still accepted by itself. Use free declared or suggested ports.
Select up to thirteen distinct desktop methods. The wizard can install
the same method on multiple ports in a permanent batch. To compare that
method on multiple ports in one run, use Pro. Several methods may use
one port in sequence. Each trial repeats the inventory for the saved list.
For a declared port it checks the selected method on that attempt. A
suggested port must still be present. A mixed inventory or a trial with
a different outer transport requires both TCP and UDP on suggestions.

In Pro, save the confirmed host. Pass `pro` with the current `version` and
`host_id` on each request. `POST /api/vps/trial-options` also takes a starting
`port` and an optional `method`. It returns a preflight report with that port in `ports` and up to
five free alternatives in `suggested`. These come from a local socket
inventory over SSH. Manual choices are allowed. Use one to thirteen distinct
port and method pairs on the same host.

Ports must be at least 1024. Exclude SSH sockets, saved installations, other
wizard reservations, unfinished batches and dedicated hops. Use only a
`free` port without a `restricted` firewall report. An `unknown` firewall
result may mean UFW is inactive, unavailable or unreadable. Check the
rules on the VPS and at the provider separately. Waymesh leaves both
firewalls unchanged.

If the wizard cannot use both sockets on the Auto port, open
**Customize tests**. The wizard checks individual listeners over the
pinned SSH connection and unchecks unavailable rows. Review the revised
selection and upload estimate before testing. A new combination of port
and transport may need another read-only check. The wizard can replace
its saved port list before a trial when a suggestion was checked for
a different transport.

Shadowsocks needs both inbound TCP and UDP. The other methods use one
TCP or UDP listener. Pass the selected `method` to trial options to check
that listener. Omitting the method keeps the Shadowsocks inventory.
For example, VLESS carries UDP through XUDP on TCP, while TUIC carries
both traffic types over QUIC on UDP.

## Running a comparison

Send `POST /api/vps/trial` with the common login fields, exactly one of
`setup_id` or `pro`, the selected `channels` array of `{port, method}` pairs,
and the zero-based `index` into that array. Each request runs only that row.
The server checks the owner, current plan, pin and reservations under the
VPS operation lock. It repeats the pinned inventory and rechecks the owner
before dispatch. One expiring unit serves only authenticated probe traffic.

Each successful HTTP response has `cleanup_confirmed` and one row in
`results`. The row contains `id`, `port`, `method`, `cleanup_confirmed`,
`tcp_ms`, `udp_ms` and `median_ms`. The two measurements cover the inner
application challenges regardless of the outer socket. Each needs three successes.
The combined score is the median of the slower time in each paired round.
Missing measurements are null. Rank only fully measured rows with
confirmed cleanup by ascending combined score. Use TCP, then UDP, then
selection order to break ties.

Editing a port or method clears that row's measurements and selection.
Unchecking a test excludes the row. Starting another comparison clears
all previous measurements, including omitted rows. Explicitly selected
roles on unchanged pairs survive a successful rerun. Promoting a backup
swaps it with the primary. Only successful rows from the current run
can be used as tested channels.

Wait for confirmed cleanup before submitting the next index. Stop on any
HTTP error, lost response, uncertain cleanup, cancellation or page exit.
A dispatched attempt retains the lock through cleanup. No later index
runs automatically. Recheck `GET /api/vps` before retrying.

## Recovery and installation

Before any remote change the console commits a fresh UUIDv4, server,
SSH port, fingerprint, trial port and the listener protocol.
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
Engine pairs require their recorded TCP or UDP listener to be absent.
The console preserves the legacy TCP-only VLESS marker. For a receipt
without a recorded transport, it requires both unless the exact unit
still identifies a legacy VLESS listener.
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
