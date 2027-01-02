# Waymesh SSH provisioning

Install one relay per UUID on a Linux x86-64 VPS with Debian 12+
or Ubuntu 24.04+, systemd, Bash, GNU core utilities, util-linux, iproute2 and
`libstdc++6`. Preflight checks for `libstdc++.so.6` in the standard x86-64
library paths. If absent, repair the host manually. Removal remains available.
The caller supplies a trusted Linux relay executable (up to 128 MiB), a private
configuration and a port from 1024 through 65535 distinct from the SSH port.
[Shadowsocks](../link/README.md) requires TCP and UDP and up to 1024 config
bytes. [Engine pairs](../engine/README.md) accept up to 4096 config bytes
and need only one IPv4 listener. VLESS, Trojan, VMess, AnyTLS, Sail, HTTP
and SOCKS use TCP. Hysteria2, TUIC and userspace WireGuard use UDP.
Both authenticated application challenges travel over that listener.
The client validates
the method, key and port before login. Use `change::Change` to replace an
installed direct or entry listener. Provisioning leaves SSH, firewall,
routing and DNS settings alone. Only an explicit, separate dependency action
can install packages.

1. Call `discover(address)` with a literal IPv4 socket address. The SSH client
   rejects the session after collecting the SHA256 host fingerprint. Ask the
   owner to compare it independently with the VPS provider console and confirm
   the exact fingerprint. Never trust a new discovery result automatically.
2. Construct `Target` with that pin and a one-use root password or unencrypted
   Ed25519 or RSA key in `SecretString`. Drop it after the operation. SSH login
   secrets stay in memory. The relay configuration travels over SSH stdin and
   persists on the VPS in a root-only file.
3. Call `preflight` with the selected ports, saved UUIDs if any, the binary
   length and the allowed entry source for a dedicated exit. For engine pairs use
   `preflight_with_protocols(target, ports, binary_size, protocols)`. Supply
   a distinct subset of direct ports as `(port, Protocol)` pairs. Omitted
   ports use Shadowsocks. Suggestions require the union of the requested
   transports. Even a stopped managed relay reserves its whole port.
   Resolve failures and repeat the check. A suggestion never changes a saved port.
4. Save the installation UUID, endpoint and relay key securely before calling
   `install`. A fresh installation returns `Created`. An identical, healthy
   deployment returns `Unchanged` after exchanging metadata only. For a
   previously confirmed instance use `verify_installed` to prevent recreating
   a missing service. Different inputs or ownership conflicts
   fail without overwriting an installation. Use separate ports and UUIDs
   for independent relays.
5. Verify authenticated TCP and UDP from outside the VPS. Local listener checks
   cannot prove provider firewall or network reachability. If the external
   probe fails, only roll back a deployment this operation created.

Generate a fresh direct pair on the desktop with
`waymesh_engine::generate_pair_for(protocol, endpoint, listen)`. Use the VPS numeric IPv4
and selected port for the client and the IPv4 wildcard and same port for
the server. The installer takes the exact `ServerConfig::config_json()`.
Keep both credentials encrypted on the desktop for retries. Only the server
file travels to the VPS. Call `ClientConfig::probe` to check both independent
challenges using the generated TLS identity and device credential or
WireGuard keys. No probe needs external egress. The entry and exit roles
are reserved for Shadowsocks.

For a two-hop channel, install the dedicated exit first. An exit restricts
both listeners to traffic from the confirmed public entry IPv4 address. A
simple UFW allow from that address or its /32 on both protocols is sufficient.
Keep the exit pending after checking the local listeners. Install the entry
separately, then probe through the entry to the exit. A failed probe can
only roll back the newly created entry. Preserve the exit for another try.

## Change an installed listener

Save encrypted copies of the previous and replacement profiles with the same
installation UUID and a fresh change UUID before calling `Change::run`. Supply
the exact files produced by `config_json` or `entry_config_json` and the same
executable as the original installation. An entry must keep its exit address,
port, method and key. Changing an exit separately would strand its entry.
Direct profiles can switch between SS2022 and any managed engine pair,
move ports or rotate credentials. Generate a fresh pair to rotate the
whole credential. A same-port conversion checks any newly required TCP
or UDP socket before restarting.

The pinned session locks /opt, verifies the existing files, unit, required
listeners, port reservations and host firewall, then stages a private
backup. The same unit restarts once the new files are ready. Expect a brief
interruption and reconnect clients, including when keeping the same port.
No parallel relay is created. The callback has 15 seconds to confirm both
authenticated transports with the replacement endpoint, through the exit
for an entry. Return true only if both pass. A failed check, EOF or expired
decision deadline triggers restoration and another verified restart.

Persist the replacement on `Committed`. Keep the old profile on `Reverted`
or `Unchanged(error)`. Check the old route externally after rollback. For an
error, cancelled call or lost reply, retain both profiles and call
`Change::reconcile` with the same IDs and bytes. Reconciliation sends only
metadata. It completes a matching committed cleanup or restores the previous
files and service after an interrupted trial. The journal reserves both ports
and blocks ordinary installation and removal until resolved. A failed restart,
unexpected file or damaged journal can require manual repair. Keep both
profiles until recovery succeeds.

## Temporary direct channel tests

Use `preflight_trial_with_protocols` with the same arguments as `preflight_with_protocols`
for a list of direct, unowned candidates. It checks systemd-run, the
mount policy of /opt and memory for one upload. After an owner-approved
preflight, call `trial` for one selected free port
and SS method or `trial_engine(target, id, port, protocol, binary)` for
a fresh engine pair. Record a fresh UUIDv4, the pinned target
identity, port and `TrialTransport` before starting. Use `protocol.into()`
for a typed engine pair. The VLESS-only `preflight_with_vless`,
`preflight_trial` and `trial_vless` calls remain available. Keep only the
information needed for a cleanup retry. Each
attempt generates a new direct relay key and uses one authenticated SSH
channel. The service receives the private JSON line through stdin. It
never writes a relay configuration file or creates a persistent unit.

The controller rechecks port reservations, sockets, firewall policy and
the platform under the installation lock. The host needs a writable,
executable /opt and a tmpfs under /run, which may be mounted noexec.
The transient `waymesh-trial-<id>.service` uses a dynamic user and a
120-second lifetime starting before upload. Inside the service's private
mount namespace, systemd covers /opt with a fresh tmpfs limited to the
binary size rounded up to a page. The service creates a mode 0700 directory
there. The host's original /opt and mount flags stay untouched. Termination
discards the private filesystem, including any partial upload, and systemd
removes the empty runtime directory under /run.
The relay accepts only readiness challenges and exits on stdin closure or
after 30 seconds. The host can still record normal SSH and service lifecycle
events in its own audit logs.

Each attempt uploads the executable once. For a 41 MB binary budget roughly
66 seconds at 5 Mbit/s or 33 seconds at 10 Mbit/s before SSH overhead and
the probe. Preflight requires MemAvailable of at least the binary size
plus 16 MiB. This snapshot cannot guarantee memory under load or within
a stricter service limit. The enclosing
shell allows 150 seconds and the client waits up to 170 seconds for the
transaction, including cleanup. A timed-out SSH channel cannot confirm
cleanup by itself.

The desktop measures three parallel TCP/UDP pairs after checking the
listener PID. Each transport needs three successes for a median. The
pair median uses the longer duration per round. Missing results indicate
incomplete probes. They do not measure throughput or Internet egress.
The client closes stdin and requires confirmation that the unit, runtime
directory, transient fragment and listeners are absent plus a successful
SSH exit status. A failed setup can also return a verified clean state.

On cancellation, a lost reply or `Error::Cleanup`, retain the UUID and stop
the batch. Call `cleanup_trial(target, id, port, transport)` with the
original host pin and fresh login. It checks the service identity before
stopping it and never takes ownership of a leftover path. Even when the
unit has already disappeared, it checks the original TCP or UDP listener,
or both for Shadowsocks. Use `TrialTransport::Unknown` only for older receipts
without a saved transport. In that case both listeners must be absent
unless the original unit identifies VLESS. A remaining listener causes
`Error::CleanupListener` and is never stopped by port. Keep the retry
record until confirmation. Expiry alone is insufficient evidence of cleanup.

## Owner SSH access

`check_access` verifies the host pin, authenticates and runs only
`/usr/bin/id -u`. It requires UID 0. No relay or package is needed.

Use `add_owner_key` only after explicit approval to grant persistent root
access on this server. It takes one standard OpenSSH `ssh-ed25519` public
key without options. A short optional user@host comment is discarded.
Only the validated canonical key travels over SSH stdin. The operation
never generates a key, edits sshd settings or disables existing logins.

This optional operation requires Python 3, OpenSSH sshd and ssh-keygen
on the VPS. It installs no tools. The server must use the standard sshd
configuration file and root home. The check uses
[`sshd -T -C`](https://man.openbsd.org/sshd.8) for the current connection.
Use manual administration for custom daemon arguments, managed access,
additional [key sources](https://man.openbsd.org/sshd_config.5),
key options, ACLs or nonstandard paths. Root must own `/root` and
`/root/.ssh` with mode 0700 and `authorized_keys` with mode 0600.
Missing SSH directory and file are created privately. Existing permissions
and entries are preserved. Links and conflicting or unparseable records are
refused. The file limit is 256 KiB and 512 plain keys.

An exclusive advisory lock serializes cooperating edits. Avoid concurrent
administrative changes. The script checks fingerprints, appends at most one
line and verifies the result. A repeated key returns `Unchanged`. An interrupted
operation can leave a newly created directory, an empty file or an incomplete
append. Inspect the file before retrying an unconfirmed update. Verify a fresh
login using the corresponding private key separately. Keep the existing
login available. To revoke access, remove the exact public key manually
from the server after confirming another login works.

## Local checks and packages

The read-only script inspects up to 16 selected ports and suggests at most
one alternative per selection from 20000–20127. It reads local TCP and UDP
socket tables and reserved relay ports without binding, contacting other hosts
or listing unrelated services in the reply. A matching UUID requires intact
ownership, service and socket checks for `owned`. The script takes a shared
lock on the existing /opt directory, creates no lock files and uploads no
relay files. Free space must cover all requested binaries plus 16 MiB.
The installer repeats the local checks under an exclusive directory lock.
Another service can still bind before startup. All required sockets must belong to
the new service before installation succeeds. An unrelated socket on
the unused transport is left alone. A shared listener, mismatched PID
or extra listener owned by the relay on that port fails verification.

Firewall results describe simple active UFW rules only. Inactive or unreadable
UFW produces `unknown`. Installation and verification also check for blocking local rules.
Provider firewalls and public reachability remain unverified until probing.
Running the SSH wrapper requires Bash, /usr/bin/env and /usr/bin/timeout.

After explicit package approval, `install_dependencies` can request iproute2,
util-linux, diffutils, findutils and grep for missing tools. Other missing
utilities need manual repair. The optional index refresh requires separate
consent. Without it, empty indexes prevent installation. The script uses
the host's trusted APT configuration, validates the simulated plan and checks
the actual archives before installation. It rejects removals, upgrades and
unexpected packages. Both checks use only the approved missing packages
and a few runtime libraries when iproute2 is missing and approved.
Package manager hooks remain part of the host's trust boundary. A busy
package manager, partial transaction or timeout calls for inspection and
a fresh preflight. Package installation has no automatic rollback.

## Ownership and recovery

For each lowercase UUID without hyphens, the installer owns
`/opt/waymesh-relay-<id>/` and two links named
`waymesh-relay-<id>.service` in `/etc/systemd/system/` and its
`multi-user.target.wants/` directory. systemd starts a dynamic unprivileged user
and delivers the configuration through `LoadCredential`. The client checks
the server key before login, limits command output to 4 KiB and bounds login
and ordinary execution to 15 and 150 seconds respectively.

The installer requests an upload only for fresh staging. A retry can
discard a marked partial upload after comparing every saved prefix with
the new upload. An `incomplete` report identifies an intact directory
published with a pending marker. Retry the original install to check
the exact digests, repair missing links and start a stopped pending unit.
The marker is removed only after all required listeners pass. Starting a
pending service returns `Created`. An already active service returns
`Unchanged` and survives a failed external probe. A stopped service
without a marker requires manual review.

Ordinary errors trigger cleanup. During explicit removal a root-only
receipt under /opt records the directory identity and file digests.
Repeat removal explicitly after interruption. Never reinstall over that
receipt. A hard shutdown, unmarked artifact, damaged marker or mismatch
can require manual inspection. Never remove unrelated files to force a retry.

For a saved installation, `Removal::prepare` verifies the host key and logs
in. Persist a pending removal before calling `Removal::execute`. If that
write fails, drop the prepared session. Keep the UUID and encrypted key
until removal is confirmed. A missing SSH exit status leaves the result
unknown even if the command printed its expected reply.

## Checks

Run from the workspace root in a disposable Linux container.

```sh
cargo fmt --all --check
cargo clippy --locked -p waymesh-link -p waymesh-engine -p waymesh-provision -p waymesh-relay --all-targets -- -D warnings
cargo test --locked -p waymesh-link -p waymesh-engine -p waymesh-provision -p waymesh-relay
```

The SSH fixture uses ephemeral loopback keys and sockets. Owner key tests
use a temporary home, synthetic sshd policy output, Python 3 and the system
ssh-keygen. The test UID must have a local account entry. Linux transaction
tests use the production shell scripts in a temporary tree with mock root,
systemd, firewall, socket and package commands. They cover inactive services,
stale socket owners, competing locks, low disk space, narrow UFW rules,
partial installations and APT failures. The SSH fixture simulates a timeout
exit code and missing status. The tests do not install real packages, execute
the uploaded binary or verify a live systemd boot, public reachability or
provider firewall rules.
