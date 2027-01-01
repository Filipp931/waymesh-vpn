# SSH provisioning

- Keep discovery credential-free and verify the host key before authentication.
- Test only with disposable Linux containers, loopback and synthetic data.
  Never exercise the installer against the host or a live server.
- Preserve fixed paths, conflict checks, rollback and idempotent retries.
  Keep credentials and relay configuration out of commands, errors and logs.
- Run the commands in README.md after changing the installer.
- Validate the private configuration with waymesh-link before login. Pass its exact bytes over stdin.
