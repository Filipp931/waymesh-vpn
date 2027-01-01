# Waymesh SSH provisioning

Install one relay per UUID on a Linux x86-64 VPS with Debian 12+
or Ubuntu 24.04+, systemd, Bash, GNU core utilities, util-linux and iproute2.
The caller supplies a trusted Linux relay executable (up to 128 MiB), a private
[relay configuration](../link/README.md) (up to 1024 bytes) and a free TCP/UDP
port from 1024 through 65535 distinct from the SSH port. The client validates
the method, key and port before login. Changing the method changes the file
digest and requires a separate deployment. Provisioning leaves SSH, firewall,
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
   length and the allowed entry source for a dedicated exit. Resolve failures
   and repeat the check. A suggestion never changes a saved port.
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

For a two-hop channel, install the dedicated exit first. An exit restricts
both listeners to traffic from the confirmed public entry IPv4 address. A
simple UFW allow from that address or its /32 on both protocols is sufficient.
Keep the exit pending after checking the local listeners. Install the entry
separately, then probe through the entry to the exit. A failed probe can
only roll back the newly created entry. Preserve the exit for another try.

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
Another service can still bind before startup. Both sockets must belong to
the new service before installation succeeds.

Firewall results describe simple active UFW rules only. Inactive or unreadable
UFW produces `unknown`. Installation also checks for blocking local rules.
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
and execution to 15 and 150 seconds respectively.

The installer requests an upload only for fresh staging. A retry can
discard a marked partial upload after comparing every saved prefix with
the new upload. An `incomplete` report identifies an intact directory
published with a pending marker. Retry the original install to check
the exact digests, repair missing links and start a stopped pending unit.
The marker is removed only after both local listeners pass. Starting a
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
cargo clippy --locked -p waymesh-link -p waymesh-provision --all-targets -- -D warnings
cargo test --locked -p waymesh-link -p waymesh-provision -p waymesh-relay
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
