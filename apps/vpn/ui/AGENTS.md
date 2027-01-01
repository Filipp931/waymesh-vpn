# Embedded console

- Keep runtime assets local. The server embeds index.html with invite.js, outage.js and vps.js at their flow markers before adding a CSP nonce.
- The outage demo uses its own synthetic policy. Model receipt, activation and eligibility separately. Never send demo actions to Access, policy storage, VPS or worker APIs.
- Escape untrusted labels. Keep owner tokens in memory and device private keys nonextractable. Send invitations only to the same origin.
- Route selection belongs to /api/simulate. Keep trial failures separate from the saved policy. Check both locales and narrow screens.
- Keep live operations separate from previews. Require independent SSH pin confirmation before collecting credentials, and fresh credentials for removal. Never export desktop keys. Trust only worker status for the tunnel indicator.
- Channels on one host need distinct ports. Show ciphers under Shadowsocks 2022 and authenticated TCP + UDP duration separately from worker status. Require explicit opt-in before connecting after batch setup. Keep device exports on the supported native profile format.
- Cover partial batches, same-host port conflicts, cancellation and paging in both locales with intercepted VPS requests.
- After building the vpn binary, run `node --test apps/vpn/ui/*.browser.cjs apps/vpn/ui/invite.test.cjs` with Playwright and Chromium in isolated Linux Docker. Set WAYMESH_BIN for a packaged build. Mock all VPS actions.
