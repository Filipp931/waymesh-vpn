# Windows session worker

- Preserve explicit UAC consent, fixed paths, private local IPC and process identity checks.
- Never pass endpoint details in arguments, environment variables, files or diagnostics.
- Keep the GUI unelevated. Launch a single tunnel per worker and await teardown.
- Reject unknown IPC versions and methods. Check every supported key length on both sides.
- Exercise the protocol with in-memory streams only. Never invoke UAC, the installer,
  a driver or Windows networking in tests. Run the offline Docker checks in README.md.
