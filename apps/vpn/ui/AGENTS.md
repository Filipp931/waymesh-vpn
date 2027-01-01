# Embedded console

- Keep runtime assets local. The server embeds index.html and inserts invite.js at the device flow marker before adding a CSP nonce.
- Escape untrusted labels. Keep owner tokens in memory and device private keys nonextractable. Send invitations only to the same origin.
- Route selection belongs to /api/simulate. Keep trial failures separate from the saved policy. Check both locales and narrow screens.
- After building the vpn binary, run `node --test apps/vpn/ui/board.browser.cjs` with Playwright and Chromium available. Set WAYMESH_BROWSER to select a browser channel.
