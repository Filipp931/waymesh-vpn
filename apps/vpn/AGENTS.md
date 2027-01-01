# Console maintenance

- Keep embedded assets in [ui/](ui/) and browser tests and fixtures in [tests/ui/](tests/ui/). Follow the [UI instructions](ui/AGENTS.md) when editing either directory.
- Keep the owner API on IPv4 loopback. The optional HTTPS proxy gets the guest router only. Test both listeners with real requests.
- The Windows double-click path uses the normal owner bootstrap and opens only the bound loopback origin. Test with an injected prompt and browser, temporary storage and ephemeral ports. Leave real browser profiles and Windows startup settings untouched.
- Never put credentials, invitation tokens, device labels or request bodies in logs. Keep invitations in URL fragments until the explicit POST exchange.
- Use the access crate for authorization and device proof validation. Use the same policy crate for previews and saves. Keep blocking database and password work off the async runtime.
- Keep policy simulation separate from live VPS actions. Require an authenticated owner, verified SSH fingerprint and durable installation identity before deployment. Roll back only newly created services. Never export desktop keys.
- Validate the whole channel list before deployment. Recheck owner authorization for each serial attempt. Stop after SSH refusal or uncertain cleanup. Preserve the exact AES-256-GCM descriptor bytes used for existing encrypted keys and the v1 device profile. Bind other methods to the stored identity.
- Keep preflight read-only and pinned. Allow package installation only through the dedicated action with explicit package and index-refresh approval. Recheck the entire request before any deployment.
- Save public wizard settings after pin confirmation, before login or package changes. Invalidate outdated edits. Commit batch order and methods before the first reservation. Resume only the requested ID with fresh credentials and verify confirmed installations without uploading. Removal must invalidate the revoked step before sending the command. Test restarts after every durable step.
- Bind one exit to one entry before releasing a configuration. Never probe, pool, connect or export an exit. Probe both transports through the entry. Keep the exit bound after rollback or entry removal. Emergency exit removal must block the entry while preserving its separate removal record.
- Start the worker only after an explicit request. Report its actual readiness and exit. Exercise worker and rollback paths with synthetic signals only.
- Resolve every pool UUID from a confirmed, ready desktop installation. Keep one stable disconnect handle across switches, outages and stale reports. Keep worker measurements separate from saved direct checks.
- Keep GeoRU owner-only. Use one console-scoped updater outside the control and worker locks. Keep CLI serve manual by default. Test with synthetic snapshots and clocks, without contacting registries. Address previews must use the tunnel library and stay local.
- Check formatting, Clippy and tests for `vpn` in isolated Linux Docker with temporary state, ephemeral ports and readiness signals. Never invoke UAC, touch real hosts or install drivers in tests.
