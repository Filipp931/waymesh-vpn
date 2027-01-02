# SSH provisioning

- Keep discovery credential-free and verify the host key before authentication.
- Test only with disposable Linux containers, loopback and synthetic data.
  Never exercise the installer against the host or a live server.
- Preserve fixed paths, conflict checks, rollback and idempotent retries.
  Keep credentials and relay configuration out of commands, errors and logs.
- Run the commands in README.md after changing the installer.
- Validate the private configuration with waymesh-link (SS2022) or waymesh-engine (direct VLESS TLS) before login. Pass its exact bytes over stdin.
- Check only TCP ingress for VLESS. Verify TCP and XUDP through it. Keep
  each side's listener requirements separate during change and rollback.
- Keep preflight read-only. Recheck local ports under the installer lock.
  Never mutate firewall rules or install packages as a side effect of a check.
- Keep APT behind a separate owner action with an explicit package list.
  Mock package operations in transaction tests. Require a second opt-in to refresh indexes.
- Exercise interruption boundaries without sleeps. Retry only proven
  transaction state. Verification must never upload or recreate a service.
- Start probe-only trials inside an expiring transient unit before uploading
  any bytes. Keep the key off disk. Never report success without verifying
  cleanup and the SSH exit status. Retry only cleanup for the original UUID.
