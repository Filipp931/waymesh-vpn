# Waymesh console

The `vpn` executable serves an embedded browser UI. The owner can deploy a relay to a dedicated VPS, verify it, connect a Windows desktop or export a separate device profile. The Routes simulator uses [example policy](../../crates/policy/examples/route.json) inputs. Its rules and health values have no effect on a live tunnel. The access lists start empty.

## Start

### Windows desktop

1. [Verify and extract the Windows package](../../docs/packaging.md). Double-click `vpn.exe` as a regular user from a private folder on a local fixed drive. The executable contains the UI. On the first run, type a new owner password twice in the console window. Input is hidden. Use at least 15 characters and at most 1024 UTF-8 bytes.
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

## Set up a live relay

The local owner API reports available features in `GET /api/vps`. For deployment, build `waymesh-relay` on Linux x86-64 and supply the absolute path of that trusted executable as `WAYMESH_RELAY_PATH` when building `vpn`. The build checks ELF structure and architecture. Verify provenance separately. An ordinary build without the payload can manage saved installations but cannot deploy. Windows activation also requires the [packaged worker](../../crates/worker/) and its pinned x64 Wintun build input.

1. Use a dedicated Debian 12+ or Ubuntu 24.04+ x86-64 host with systemd. Follow the [VPS prerequisites](../../crates/provision/README.md). Allow inbound TCP and UDP on a free port from 1024 through 65535 distinct from the SSH port. The installer leaves firewall rules unchanged.
2. Discover the SSH host key using the public IPv4 address and SSH port. Setup rejects private, CGNAT and local addresses, the tunnel subnet `198.18.237.0/30`, DNS address `1.1.1.1` and probe address `192.0.2.1`. Compare the SHA256 fingerprint with the one in a separately trusted provider console. Stop on a mismatch. After verification, supply one root login method for this operation, either a password or an unencrypted SSH key.
3. Use a dedicated installation for the desktop. The console stores a UUID and an encrypted relay key before uploading the service. It verifies authenticated TCP and UDP from this computer. Successful verification establishes relay reachability only. If verification fails, the console attempts to remove only a service created by this request.
4. Choose **Install & connect** for a new desktop or **Connect** for a verified one. Confirm the Windows elevation prompt. The connection is reported as active only after the worker signals readiness. Keep the console running. Closing the browser tab or signing out leaves the tunnel running. Disconnect and wait for confirmation before exiting the console, checking any relay or changing installations. While a worker is active, discovery and direct probes return HTTP 409 and leave saved results intact. Starting the console never automatically activates the worker.
5. To add a mobile device, install another relay on its own port with `device` set to true. Export that profile and transfer it privately to the intended client. The exported JSON contains a bearer secret. Keep it out of shared folders, backups without encryption, messages and URLs. Remove temporary copies after import. A copied key grants the same access until the corresponding service is removed.

### Multiple channels

Open **Advanced setup** to select up to 16 desktop channels per operation on one VPS. Choose a separate free TCP and UDP port for each. Repeat setup for more ports or another host. Each channel has an independent service, UUID, key and check result. The three options are Shadowsocks 2022 cipher choices. Channels on one host share its network and availability. Only one desktop tunnel can be active.

The default method is `2022-blake3-aes-256-gcm`. The other methods are `2022-blake3-aes-128-gcm` and `2022-blake3-chacha20-poly1305`. For a separate device, use a single installation and select a method supported by that client. Older clients that accept only v1 profiles require the default method.

Verify the fingerprint once and supply the SSH credential once. The console checks all requested ports and saved identities before deployment. Each installation uses its own pinned SSH connection. A failed relay check triggers cleanup of that newly created service only. Other successful channels remain available. A rejected SSH login, changed host key or uncertain cleanup stops further attempts. After five minutes no new channel starts. An active installation can still finish verification and cleanup. Signing out blocks subsequent starts. Closing the tab alone leaves an accepted operation running.

Use **Check all** to check saved channels one at a time after disconnecting. The duration measures one combined authenticated TCP and UDP check from this computer, including setup time. A failed check can end early. These values do not measure throughput or predict application latency.

**Recovery and removal.** If the browser loses contact, sign back in and inspect status before retrying. A new check can recover a verified installation after a network failure. For a pending or unconfirmed installation, checks update timing only. They cannot clear a deployment warning or enable connection or profile export. If cleanup is unconfirmed, inspect the [scoped service and files](../../crates/provision/README.md#ownership-and-recovery) before retrying. Retry installation with the same address, ports, method, verified fingerprint and device choice to reuse the existing UUID and key. Changes to a pinned identity require separate review.

Disconnect leaves the VPS intact. Remove requires a fresh SSH login and the original fingerprint. It targets the selected installation UUID and forgets the local key after confirmed removal.

## Try the policy and access flow

1. Sign in, open Routes and inspect the `family` group. With the example inputs, 70 of 100 new flows use channel 1 and 30 use channel 2. Simulate a failure of channel 3 to select channel 4. Disable both exits to see denial. Failure toggles are transient.
2. Save an edit. The server validates all groups, nodes, directed edges and health samples. A stale policy revision returns HTTP 409. Reload before reapplying your edit.
3. Create an access group linked to a saved route group. Add a person, issue an invitation and open it in a separate browser window. Local invitations work on the same computer. A separate HTTPS endpoint is needed for another device.
4. Review the submitted device before approving it. The model and OS are self-reported. The signature proves possession of a device key. Verify the requester independently. A fresh device proof reads current membership after an approval or move. Revocation blocks subsequent profile requests.

The guest profile contains membership and revision metadata. Approval does not issue a relay credential. Revocation in Access has no effect on separately exported relay keys or existing tunnels.

### Outages & versions

Open **Routes → Outages & versions** for a temporary example with 10 entries and 30 exits. Each entry can reach every exit. The console sends synthetic inputs to `/api/simulate` to select a path for a new connection. Losing the last entry or exit blocks the connection. **Back to planner** returns to the original draft and failure toggles.

Choose **Keep only 1 + 1** and **Add demo user**. The owner's PC signs a new snapshot without a relay vote. Healthy VPS apply it immediately unless you select **Delay activation**. In this example the new snapshot stays separate from the active one. Existing, authorized profiles can still use v1 while the new user waits for v2. A revoked or invalid grant cannot use the older version to regain access.

Click an offline VPS to bring it back. It receives the latest snapshot and waits outside the eligible pool. **Simulate successful checks** models confirmation of the signed contents, application and a successful channel check. Equal version numbers alone cannot establish that the contents match.

Only route evaluation runs on the server. Signing, delivery, activation and checks are simulated in the tab. They do not create an account, change a policy or contact a VPS.

## Optional guest endpoint

```text
vpn serve --public-origin https://enroll.example.org --guest-port 8788
```

Replace the example origin with the canonical HTTPS origin of a reverse proxy on the same machine. Omit a trailing slash and the default HTTPS port. Serve only that origin at the proxy. Forward the original Host and Origin headers to `http://127.0.0.1:8788`, including a nondefault public port if used. Keep the owner port private. The proxy must terminate TLS, limit requests and avoid recording request bodies, secrets or device metadata. The console ignores forwarded IP headers and reports the TCP peer, typically the local proxy.

The additional listener permits the UI and only three JSON POST endpoints. Both listeners share a guest limit of 32 API requests per second. Credentials never belong in the URL query. Send the invitation as `/#invite=<opaque-token>` so its fragment stays in the browser.

## HTTP contract

Use JSON POST bodies except for `GET /api/state` and `GET /api/vps`. The console rejects query strings, unexpected Host or Origin headers, cross-site API requests and malformed bodies. Sign in with `POST /api/login` and `{"password":"…"}`. Keep the returned token in memory and send `Authorization: Bearer <token>` for owner requests. Sessions last up to 12 hours. One password check runs at a time and five failed attempts trigger the access store cooldown. Login and guest requests are capped at 8 KiB. VPS requests accept up to 80 KiB within 10 seconds. Response deadlines are 670 seconds for a batch and 390 seconds for other VPS requests. Other requests are capped at 256 KiB. API errors contain an `error` string.

| Owner path under `/api` | Input or result |
| --- | --- |
| `GET /state` | Groups, people, devices, saved policy and health, network ID, control revision and optional public origin |
| `GET /vps` | `relay_available`, `worker_available`, `busy`, `active_id`, `connection`, `error`, and `installations` with public fields including `method`, `status`, `error`, nullable `probe_ms` and `probed_at` (Unix seconds) |
| `/vps/discover` | `server`, `ssh_port`. Returns the unverified SSH `fingerprint` without attempting login |
| `/vps/install` | `server`, `ssh_port`, `port`, optional `method`, `fingerprint`, `device` (boolean), and exactly one of `password` or `private_key`. Returns `id` after verification |
| `/vps/batch` | Same host, fingerprint and login fields. Set `device` to false and supply `channels` with 1–16 objects containing `port` and `method`. HTTP 200 returns ordered `results`. Inspect each `status` for `ready` or `failed`. Skipped entries have a null `id` and leave saved state unchanged |
| `/vps/probe` | `id`. Authenticates TCP and UDP. Only confirmed installations can change status through a probe |
| `/vps/connect`, `/vps/disconnect` | `id` of the desktop installation. One active worker per console |
| `/vps/export` | `id` of a ready device installation. Returns `format`, `server`, `port`, and a standard Base64 `key`. AES-256-GCM keeps `waymesh-client/v1`. Other methods use `waymesh-client/v2` and include `method` |
| `/vps/remove` | `id`, `fingerprint` and either `password` or `private_key` |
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

Create a backup from the owner console. The encrypted archive includes policy, access data and saved installations. It omits sessions and unused invitations. The access crate caps the SQLite image at 256 MiB.

Installation addresses and fingerprints are visible in the live database. Relay keys are individually encrypted using XChaCha20-Poly1305 with the immutable installation identity as associated data. A successful owner login derives the wrapping key via Argon2id with a separate domain and network UUID. Sign in again after a restart or restore to unlock saved keys. Preserve the owner password with your recovery materials. Changing it directly through the access library without re-encrypting keys makes them inaccessible. SSH login credentials are never saved. Restoring local state does not recreate removed services on the VPS.

Store the encrypted file in `backups/` separately from the random `recovery.key`. Preserve the latest trusted matching `checkpoints/*.json` and network UUID independently in rollback-resistant storage. The files initially share one machine, so local creation alone cannot protect against loss of that machine or compromise of its data directory. A checkpoint supplied by an untrusted archive source cannot establish freshness.

Stop the original instance and use an unused destination with an existing private parent directory.

```text
vpn restore --data-dir NEW_DIR --archive ARCHIVE --checkpoint TRUSTED_JSON --key KEY_FILE --network UUID
vpn serve --data-dir NEW_DIR
```

The restore verifies the exact encrypted bytes, key, network and revision. A failed restore can leave an incomplete directory. Retry with a new destination. A successful restore generates a new backup key. Preserve the old key for older archives. Device profiles return HTTP 503 for 121 seconds from the start of recovery so earlier proofs can expire even with permitted clock skew. This guard survives restarts. Keep the host clock accurate and reconcile any decisions made after the snapshot before reconnecting the guest proxy.
