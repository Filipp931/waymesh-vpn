# Waymesh console

The `vpn` executable serves an embedded browser UI, manages access requests and simulates route selection. It opens no tunnels, contacts no remote nodes and changes no operating system routes. Initial channels and health samples come from the [example policy](../../crates/policy/examples/route.json). The access lists start empty.

## Start

### Windows desktop

1. Double-click `vpn.exe` from a private folder. The executable contains the UI. On the first run, type a new owner password twice in the console window. Input is hidden. Use at least 15 characters and at most 1024 UTF-8 bytes.
2. Sign in with that password in your default browser. If no tab opens, use the address printed in the console window. The desktop launcher opens only `http://127.0.0.1:8787` after successfully binding the port. If startup fails, check the error in the window before pressing Enter. Never enter your password on a page served by a different process.
3. Keep the console window open while working. Reopen the printed address if you close the browser tab. Press Ctrl+C to stop the server. If you close the console window, double-click the executable again and sign in. The owner and saved settings remain in `%LOCALAPPDATA%\Waymesh`. A second copy cannot take over an active directory.

**Optional startup at Windows sign-in.** After completing setup, keep the executable at a stable path under your control. Press Win+R, enter `shell:startup` and create a shortcut in that folder with a target such as `"C:\Path To\vpn.exe" serve`. Replace the quoted path with yours. On your next sign-in the shortcut starts only the initialized local server. Open the address printed in its window to sign in. Delete the shortcut to disable future launches and use Ctrl+C to stop a running copy. Waymesh creates no startup entries on its own.

### Command line

Build from the workspace root with `cargo build --release -p vpn --locked`. Run the following commands with the resulting `target/release/vpn` or `vpn.exe` on your path.

```text
vpn init
vpn serve
```

Set a new owner password at the hidden prompt. Use at least 15 characters and at most 1024 UTF-8 bytes. For automation, pass one password line from a private pipe to `vpn init --stdin` and close the pipe. Keep it out of command arguments and shell history.

Visit the printed URL, normally `http://127.0.0.1:8787`. Use the numeric address exactly. Change the port with `--port`. Stop the foreground process with Ctrl+C.

Both commands accept `--data-dir DIR` and default to `Waymesh` under the user's local application data directory. Windows uses `%LOCALAPPDATA%\Waymesh`. Choose a private, local directory and restrict its permissions to the operator. New Unix directories use mode 0700. Existing directory permissions are preserved. One process owns the directory at a time. The live SQLite database is unencrypted.

## Try a complete flow

1. Sign in, open Routes and inspect the `family` group. With the example inputs, 70 of 100 new flows use channel 1 and 30 use channel 2. Simulate a failure of channel 3 to select channel 4. Disable both exits to see denial. Failure toggles are transient.
2. Save an edit. The server validates all groups, nodes, directed edges and health samples. A stale policy revision returns HTTP 409. Reload before reapplying your edit.
3. Create an access group linked to a saved route group. Add a person, issue an invitation and open it in a separate browser window. Local invitations work on the same computer. A separate HTTPS endpoint is needed for another device.
4. Review the submitted device before approving it. The model and OS are self-reported. The signature proves possession of a device key. Verify the requester independently. A fresh device proof reads current membership after an approval or move. Revocation blocks subsequent profile requests.

The profile contains membership and revision metadata. A future tunnel adapter must separately issue credentials and terminate existing connections.

## Optional guest endpoint

```text
vpn serve --public-origin https://enroll.example.org --guest-port 8788
```

Replace the example origin with the canonical HTTPS origin of a reverse proxy on the same machine. Omit a trailing slash and the default HTTPS port. Serve only that origin at the proxy. Forward the original Host and Origin headers to `http://127.0.0.1:8788`, including a nondefault public port if used. Keep the owner port private. The proxy must terminate TLS, limit requests and avoid recording request bodies, secrets or device metadata. The console ignores forwarded IP headers and reports the TCP peer, typically the local proxy.

The additional listener permits the UI and only three JSON POST endpoints. Both listeners share a guest limit of 32 API requests per second. Credentials never belong in the URL query. Send the invitation as `/#invite=<opaque-token>` so its fragment stays in the browser.

## HTTP contract

Use JSON POST bodies except for `GET /api/state`. The console rejects query strings, unexpected Host or Origin headers, cross-site API requests and malformed bodies. Sign in with `POST /api/login` and `{"password":"…"}`. Keep the returned token in memory and send `Authorization: Bearer <token>` for owner requests. Sessions last up to 12 hours. One password check runs at a time and five failed attempts trigger the access store cooldown. Login and guest requests are capped at 8 KiB. Other requests are capped at 256 KiB. API errors contain an `error` string.

| Owner path under `/api` | Input or result |
| --- | --- |
| `GET /state` | Groups, people, devices, saved policy and health, network ID, control revision and optional public origin |
| `/groups` | `name`, `policy_group` |
| `/groups/update` | `group_id`, `expected_version`, `policy_group` |
| `/people` | `name`, `group_id` |
| `/people/move` | `person_id`, `expected_version` from membership, `group_id` |
| `/invites` | `person_id`, `ttl_secs` from 1 to 604800. Returns the token once |
| `/invites/cancel` | `invite_id` for an unused invitation |
| `/devices/approve`, `/devices/reject`, `/devices/revoke` | `device_id` |
| `/simulate` | [Request](../../crates/policy/examples/route.json) with draft policy, group, health and failed links. Returns one decision and a histogram of 100 new flows at the same site, starting at `seq` |
| `/policy` | `policy` with its current revision and `health`. Advances both policy and control revisions atomically. Existing access groups must still resolve |
| `/backup` | `{}` returns archive and checkpoint paths relative to the data directory, network ID and control revision |
| `/logout` | `{}` invalidates the current owner session |

Guest requests use `POST /api/preview` with `token`, `POST /api/claim` with `token` and a signed `claim`, and `POST /api/profile` with a fresh signed device proof. See [canonical signed bytes](../../crates/access/src/proof.rs). Keep the signing key on the device. Signatures and public keys are JSON arrays of bytes. Times are UTC Unix seconds.

## Recovery

Create a backup from the owner console. The encrypted archive includes policy and access data. It omits sessions and unused invitations. The access crate caps the SQLite image at 256 MiB.

Store the encrypted file in `backups/` separately from the random `recovery.key`. Preserve the latest trusted matching `checkpoints/*.json` and network UUID independently in rollback-resistant storage. The files initially share one machine, so local creation alone cannot protect against loss of that machine or compromise of its data directory. A checkpoint supplied by an untrusted archive source cannot establish freshness.

Stop the original instance and use an unused destination with an existing private parent directory.

```text
vpn restore --data-dir NEW_DIR --archive ARCHIVE --checkpoint TRUSTED_JSON --key KEY_FILE --network UUID
vpn serve --data-dir NEW_DIR
```

The restore verifies the exact encrypted bytes, key, network and revision. A failed restore can leave an incomplete directory. Retry with a new destination. A successful restore generates a new backup key. Preserve the old key for older archives. Device profiles return HTTP 503 for 121 seconds from the start of recovery so earlier proofs can expire even with permitted clock skew. This guard survives restarts. Keep the host clock accurate and reconcile any decisions made after the snapshot before reconnecting the guest proxy.
