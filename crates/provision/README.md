# Waymesh SSH provisioning

Install one relay per UUID on a dedicated Linux x86-64 VPS with Debian 12+
or Ubuntu 24.04+, systemd, Bash, GNU core utilities, util-linux and iproute2.
The caller supplies a trusted Linux relay executable (up to 128 MiB), a private
[relay configuration](../link/README.md) (up to 1024 bytes) and a free TCP/UDP
port from 1024 through 65535 distinct from the SSH port. The client validates
the method, key and port before login. Changing the method changes the file
digest and requires a separate deployment. This crate installs no packages
and changes no SSH, firewall, routing or DNS settings.

1. Call `discover(address)` with a literal IPv4 socket address. The SSH client
   rejects the session after collecting the SHA256 host fingerprint. Ask the
   owner to compare it independently with the VPS provider console and confirm
   the exact fingerprint. Never trust a new discovery result automatically.
2. Construct `Target` with that pin and a one-use root password or unencrypted
   Ed25519 or RSA key in `SecretString`. Drop it after the operation. SSH login
   secrets stay in memory. The relay configuration travels over SSH stdin and
   persists on the VPS in a root-only file.
3. Save the installation UUID, endpoint and relay key securely before calling
   `install`. A fresh installation returns `Created`. An identical, healthy
   deployment returns `Unchanged`. Different inputs or ownership conflicts
   fail without overwriting an installation. Use separate ports and UUIDs
   for independent relays.
4. Verify authenticated TCP and UDP from outside the VPS. Local listener checks
   cannot prove provider firewall or network reachability. If the external
   probe fails, only roll back a deployment this operation created.

## Ownership and recovery

For each lowercase UUID without hyphens, the installer owns
`/opt/waymesh-relay-<id>/` and two links named
`waymesh-relay-<id>.service` in `/etc/systemd/system/` and its
`multi-user.target.wants/` directory. systemd starts a dynamic unprivileged user
and delivers the configuration through `LoadCredential`. The client checks
the server key before login, limits command output to 4 KiB and bounds login
and execution to 15 and 150 seconds respectively.

The installer stages and checks both files, verifies ownership and checks
both socket owners. Ordinary install errors trigger cleanup. A power loss,
interrupted connection or failed cleanup can leave incomplete state. Retry
with the same inputs and inspect the scoped paths and unit before any manual
repair. `uninstall` requires the original UUID, manifest, links and intact
service definition. Missing installations are harmless. Never remove an
unrelated or modified unit to make a retry succeed.

For a saved installation, `Removal::prepare` verifies the host key and logs
in. Persist a pending removal before calling `Removal::execute`. If that
write fails, drop the prepared session. Keep the UUID and encrypted key
until removal is confirmed. A missing SSH exit status leaves the result
unknown even if the command printed its expected reply.

## Checks

Run from the workspace root in a disposable Linux container.

```sh
cargo fmt --all --check
cargo clippy --locked -p waymesh-provision --all-targets -- -D warnings
cargo test --locked -p waymesh-provision
```

The SSH fixture uses ephemeral loopback keys and sockets. Linux transaction
tests use a temporary tree and substitute systemd, firewall and socket
inspection commands. They do not execute the uploaded binary or verify a live
systemd boot, public reachability or provider firewall rules.
