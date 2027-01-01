# Browser enrollment

Open the single-use invitation on the intended device in a regular browser profile. The page replaces the fragment with `#device` before sending a same-origin preview. Preview only checks availability and expiry. **Request access** creates an Ed25519 key pair and submits a signed request. The model and OS are self-reported. The server sees the connected peer address, which can belong to a reverse proxy.

The owner approves a pending request in the local console. **Device details** reveals the immutable device ID for comparing similar requests. No pairing code is required. Bookmark the cleaned page and use **Refresh status** to check the latest decision. Each refresh signs a fresh nonce and timestamp. Keep the system clock within 60 seconds of the server. Approval shows the current policy group and revision. This page neither creates a VPN tunnel nor changes system routes.

## Recovery and privacy

- Use HTTPS for remote devices. HTTP on IPv4 loopback is for local testing.
- The browser stores a nonextractable private key, device ID, labels and save time in IndexedDB for this origin. The invitation and owner session stay out of device storage. Protect the origin and browser profile since same-origin scripts can still use the key.
- If a claim reply is lost, retry in the **same tab**. An identical signed retry can succeed while the request is pending and the invitation remains valid. Closing the page before the device record is saved can require a new invitation.
- Clearing site data, changing origins or losing the browser profile requires fresh enrollment. Ask the owner to reject or revoke any obsolete records. Rejected and revoked devices both see **Access denied** on refresh.

## Browser test

Build with `cargo build -p vpn --locked`. With Node.js 24, Playwright and Chromium available, run `node --test apps/vpn/tests/ui/invite.test.cjs` from the workspace root. Set `WAYMESH_BROWSER` for another installed Chromium channel or `WAYMESH_BIN` to select the binary. The test starts an isolated temporary database and an ephemeral loopback listener.
