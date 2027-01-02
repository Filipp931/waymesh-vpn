# Windows session worker

- Preserve explicit UAC consent, fixed paths, private local IPC and process identity checks.
- Never pass endpoint details in arguments, environment variables, files or diagnostics.
- Keep the GUI unelevated. Launch a single tunnel per worker and await teardown.
- Both hops use WMW4. Reject stale or unknown IPC versions and methods. Check every supported key length on both sides. Bound Sail documents before allocation, require the canonical private client schema and check both protocol and numeric endpoint against the record. Preserve legacy methods 1–4.
- Validate the complete ordered pool on both hops. Forward readiness with the initial health report. Drain crossing reports before acknowledging cleanup.
- Exercise buffered readiness followed by an immediate outage. Validate switches against the last selected channel across outages.
- Exercise the protocol with in-memory streams only. Never invoke UAC, the installer,
  a driver or Windows networking in tests. Run the offline Docker checks in README.md.
