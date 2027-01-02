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

1. Enter the public IPv4 address and SSH port of a Debian 12+ or Ubuntu 24.04+ x86-64 host with systemd. Follow the [VPS prerequisites](../../crates/provision/README.md). Setup rejects private, CGNAT and local addresses, the tunnel subnet `198.18.237.0/30`, DNS address `1.1.1.1` and probe address `192.0.2.1`. Select a VPN port from 1024 through 65535 distinct from SSH.
2. Discover the SSH host key. Compare the entire SHA256 fingerprint with a separately trusted provider console. Stop on a mismatch. Confirmation saves the settings locally so you can resume even before the first server check. Only then supply a root password or an unencrypted SSH key.
3. Choose **Check server**. Review the operating system, permissions, systemd, disk, directories, utilities, TCP and UDP sockets and local UFW rules. This read-only check reserves no port. If a port is busy, use the offered free ports and recheck, or edit the plan. Confirm inbound access in both the host and provider firewalls. Unknown UFW coverage needs manual review. Local checks cannot establish outside reachability. Waymesh leaves firewall rules unchanged.
4. If utilities are missing, review the exact packages offered. Approve the list and choose **Install missing packages** only if you trust this server's APT configuration. Refreshing indexes requires a separate opt-in. Empty indexes require that refresh. APT may add required libraries and has no automatic rollback. Waymesh repeats the check after success. Repair remaining utilities manually. After a package failure inspect APT and dpkg before retrying.
5. In **Auto**, review the [selected methods and upload size](TRIALS.md) before comparing channels. One temporary service runs at a time. Review the fastest complete result or open **All results and settings**. To skip temporary tests, select **Manual** at the start. Both modes verify the installed service.
6. For **This PC**, choose **Install & connect**. The console stores a UUID and an encrypted relay key before uploading the service. After installation it checks authenticated TCP and UDP from this computer. If either transport fails or the check times out, it waits one second and retries both together once. Both must pass in the same attempt. The displayed duration covers the last attempt. Verification establishes relay reachability only. If verification fails, the console attempts to remove only a service created by this request.
7. Confirm the Windows elevation prompt. Use **Connect** for an existing verified channel. Wait for worker readiness. Closing the browser tab or signing out leaves the tunnel running. Disconnect and wait for confirmation before exiting the console, checking any relay or changing installations. While a worker is active, discovery and direct probes return HTTP 409 and leave saved results intact. Starting the console never automatically activates the worker.
8. For **Phone or Mac**, install a separate relay on its own port using **Install & verify**. Export that profile and transfer it privately to the intended client. The exported JSON contains a bearer secret. Keep it out of shared folders, backups without encryption, messages and URLs. Remove temporary copies after import. A copied key grants the same access until the corresponding service is removed.

### Two-server channel

In **Advanced settings**, choose **Exit B** on the first VPS. Reserve its port for the public IPv4 of the intended entry A. Allow TCP and UDP from that address on B and at its provider. The SSH address of A must match the source observed at B. Check B and choose **Install exit B**. B waits after local listener checks. It is never a pool member or an exportable client endpoint.

Choose **Set up entry A** beside that exit, or choose **Entry via exit** and select a waiting B. Verify A separately. Each A uses one B. The client receives only A's endpoint and credential. The checks through A cover both transports. A verified desktop A can join a pool. If setup is interrupted, continue with the same pair.

Disconnect before removal. Remove A first and B separately. A retired B cannot accept a replacement entry. If you have lost A, **Emergency shutdown of B** asks for B's verified SSH login and explicit confirmation to remove B and block A in the console. This leaves the service on A. Remove A separately once access returns. Retry an unconfirmed removal with fresh credentials.

### Multiple channels

Open **Advanced setup** to select up to 16 desktop channels per operation on one VPS. Choose a separate port number for each. Repeat setup for more ports or another host. Each channel has its own service, installation UUID, credentials and check result. Channels on one host share its network and availability. Only one desktop tunnel can be active.

Shadowsocks 2022 requires both TCP and UDP on each port. The API default is `2022-blake3-aes-256-gcm`. The other ciphers are `2022-blake3-aes-128-gcm` and `2022-blake3-chacha20-poly1305`. For a separate device, use a single installation and select a cipher supported by that client. Older clients that accept only v1 profiles require the default cipher. Two-server channels also use Shadowsocks.

Direct desktop channels can also use ten private pairs from the [embedded engine](../../crates/engine/README.md). Each carries TCP streams and UDP datagrams over one external socket.

| External socket | Managed method IDs |
| --- | --- |
| TCP with TLS 1.3 | `vless-tls`, `trojan`, `vmess`, `anytls`, `sail`, `http`, `socks` |
| UDP with QUIC | `hysteria2`, `tuic` |
| UDP with WireGuard | `wireguard` |

TLS and QUIC use a fresh private CA, a server certificate for a generated name and a separate device credential. The engine discards the CA signing key. The client connects by IP and verifies both the name and the private chain. Rotate before the certificate expires after 1,826 days. WireGuard uses peer keys. Sail/1 is experimental. The authenticated HTTP CONNECT and SOCKS5 pairs carry datagrams through UoT v2 on the managed relay. Desktop credentials stay private and cannot be exported.

The `methods` array in `GET /api/vps` lists each `method`, `label`, `protocol`, outer `transport` (`tcp`, `udp`, `tcp+udp`), `security`, `authentication` and inner `datagrams` mechanism. Boolean flags describe `supports_datagrams`, eligibility for `device` and `cascade`, write-only `custom_uuid` rotation, `experimental` status and inclusion in the desktop `auto` selection. Supply only the method ID when selecting a channel. The server derives all transport and security settings.

In **Manual**, choose a port and protocol before confirming SSH. After the server check, install directly or choose **Preliminary trials** to open the [direct trials](TRIALS.md) table. Check the rows to test and choose **Test selected**. Only complete results can be installed from the table. Each transport needs three successful exchanges. Editing a method or port clears its result. A permanent primary and backups need distinct ports. Confirm installation separately. The wizard saves and rechecks revised settings first. With two or more verified desktop results and an empty pool selection, the console prepares a priority pool in memory. Connect that pool separately.

If cleanup is uncertain, go to **VPN** and wait for the operation to finish. Choose **Retry cleanup**, verify the SSH fingerprint and sign in again. This also works after reopening the console. No further test starts automatically.

Use **Edit** on a disconnected [installed channel](CHANNEL-EDIT.md) to move it to a new port or rotate credentials on its current port. Switching methods requires rotation. VLESS, VMess and TUIC rotations can use your own fresh UUIDv4. Leave that field empty for automatic generation. Applying the change restarts the service. Replace all exported device profiles after a successful change. If the reply was lost, refresh status and use **Recover channel** for an interrupted change. Edit managed installations on the [Pro board](PRO.md).

Verify the fingerprint once and supply the SSH credential once. The console checks all requested ports and saved identities before deployment. Each installation uses its own pinned SSH connection. A failed relay check triggers cleanup of that newly created service only. Other successful channels remain available. A rejected SSH login, changed host key or uncertain cleanup stops further attempts. After five minutes no new channel starts. An active installation can still finish verification and cleanup. Signing out blocks subsequent starts. Closing the tab alone leaves an accepted operation running.

Use **Check all** to check saved client channels one at a time after disconnecting. The duration measures one combined authenticated TCP and UDP check from this computer, including setup time. A failed check can end early. These values do not measure throughput or predict application latency.

**Continue installation** opens a saved wizard, unfinished batch or single incomplete installation. Check the per-port status, verify SSH again and supply a fresh login. The console repeats the server check. Review missing packages again if APT was interrupted. Until relay installation starts, **Edit settings** lets you correct even an unreachable address or SSH port before contacting the host. Confirm the revised plan after verifying its fingerprint. After deployment starts, resume with the original ports and methods. An intact service or a recognized interrupted installation can reuse its original identity. Resolve other conflicts manually. **Forget plan** discards the local plan only. Installed packages, services and saved keys remain.

**Recovery and removal.** If the browser loses contact, sign back in and inspect status before retrying. A new check can recover a verified installation after a network failure. For a pending or unconfirmed installation, checks update timing only. They cannot clear a deployment warning or enable connection or profile export. If cleanup is unconfirmed, inspect the [scoped service and files](../../crates/provision/README.md#ownership-and-recovery) before retrying. Retry installation with the same address, ports, method, verified fingerprint and device choice to reuse the existing UUID and key. Changes to a pinned identity require separate review.

**Disconnect** leaves the VPS intact. **Remove** requires a fresh SSH login and the original fingerprint. After login, the console marks the installation pending before sending the removal command for that UUID. It forgets the local key only after confirmed removal. If the SSH reply is lost or the console stops before saving the result, the warning and encrypted key remain. While `removal_pending` is true, the console blocks reinstallation on that port to prevent reactivating a key being revoked. Inspect the VPS and retry **Remove** with fresh credentials. An already absent installation counts as successful removal. A subsequent installation gets a fresh UUID and key.

### Channel pool

On **VPN**, choose 2–6 verified **This PC** channels under **Channel pool**. The panel appears when this build supports Windows connections and at least two channels qualify. Use different VPS for host redundancy. Separate ports on a single VPS share that host and its network. The arrows change the order. The × beside a selected channel removes it from the pool only.

- **Quality** starts with the fastest successful TCP and UDP check. A challenger needs a lead of at least 20 ms and 20% for three consecutive checks to replace a working channel.
- **Priority** prefers the first available channel from the top. A higher priority channel must win three consecutive checks before the tunnel returns to it.
- **Rotation** periodically picks the next healthy channel in order, at least 60 seconds after the last selection. A failure can trigger an earlier switch in any mode.

Choose **Connect pool** and approve the Windows prompt. Only one channel is active at a time. A switch affects new TCP connections and UDP associations. Existing traffic may stall or break. Pools containing a managed engine pair use the embedded engine for every channel, including Shadowsocks, and interrupt current connections on a switch. Rotation cannot combine bandwidth or guarantee even distribution. To use one channel alone, choose **Connect** beside it.

The active channel, available count, switch count and last report come from the worker. The duration on the active channel measures the direct TCP and UDP check. Standbys still need a tunnel check when selected. The latest event stays visible. Open **Event log** for up to 20 recent changes, including fallback and recovery. The selection in the browser is temporary. Refreshing status never starts a tunnel.

If every channel fails during startup, check the error and wait for cleanup. If they fail after activation, the worker keeps the tunnel restrictions and retries. **Waiting for VPN recovery** also appears after 120 seconds without a report. In that case the active channel and health are unknown. Use **Disconnect** to stop the session and wait for confirmation before changing servers. See [Windows tunnel behavior and limits](../../crates/tunnel/README.md#live-channel-selection).

## Try the policy and access flow

1. Sign in, open Routes and inspect the `family` group. With the example inputs, 70 of 100 new flows use channel 1 and 30 use channel 2. Simulate a failure of channel 3 to select channel 4. Disable both exits to see denial. Failure toggles are transient.
2. Save an edit. The server validates all groups, nodes, directed edges and health samples. A stale policy revision returns HTTP 409. Reload before reapplying your edit.
3. Create an access group linked to a saved route group. Add a person, issue an invitation and open it in a separate browser window. Local invitations work on the same computer. A separate HTTPS endpoint is needed for another device.
4. Review the submitted device before approving it. The model and OS are self-reported. The signature proves possession of a device key. Verify the requester independently. A fresh device proof reads current membership after an approval or move. Revocation blocks subsequent profile requests.

The guest profile contains membership and revision metadata. Approval does not issue a relay credential. Revocation in Access has no effect on separately exported relay keys or existing tunnels.

### GeoRU

Open **Routes → GeoRU**. RU describes the registered country in the RIPE NCC IPv4 allocation data. It cannot establish physical location. Enter a numeric IP, a port and TCP or UDP to preview a route. The destination goes only to the loopback owner API. The preview performs no DNS lookup or connection attempt. It reserves saved relay addresses and applies the tunnel library's [preview rules](../../crates/tunnel/README.md). **This does not enable direct routing on the live tunnel or change Windows filters.**

**Update GeoRU** checks the RIPE NCC publication and its APNIC mirror over HTTPS. The last verified copy remains available if a check fails. The release expires 72 hours after publication, even after a successful recheck. An absent, invalid or expired copy cannot qualify an IP for a direct route. The private `geo/` cache lives outside the backup. A restore starts without it.

- Double-clicking on Windows enables daily checks by default. Set the environment variable `WAYMESH_GEORU_MANUAL=1` before launch to disable them. The checkbox changes the running console until it closes. Turning it off leaves an already accepted check running.
- `vpn serve` starts in manual mode. For automatic checks, use `vpn serve --auto-georu`. For an optional Windows Task Scheduler task at user sign-in, select your verified `vpn.exe` and use `serve --auto-georu` as its arguments under the same regular user, without elevation. Initialize the owner first. Do not start a second console for that directory.
- Automatic mode checks on startup when data is missing, expired or last checked at least 24 hours ago. It checks again after 24 hours or at expiry, whichever comes first. Failures retry after five minutes, doubling up to six hours. Manual updates bypass this delay. Concurrent requests share one update. Checks run while the console process stays open, even after closing the tab.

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

Use JSON POST bodies except for `GET /api/state`, `GET /api/georu` and `GET /api/vps`. The console rejects query strings, unexpected Host or Origin headers, cross-site API requests and malformed bodies. Sign in with `POST /api/login` and `{"password":"…"}`. Keep the returned token in memory and send `Authorization: Bearer <token>` for owner requests. Sessions last up to 12 hours. One password check runs at a time and five failed attempts trigger the access store cooldown. Login and guest requests are capped at 8 KiB. GeoRU accepts up to 1 KiB. VPS requests allow 10 seconds for up to 1 KiB on `/api/vps/pool` or 80 KiB on other operations. Response deadlines are 670 seconds for a batch, 550 seconds for a single install and 390 seconds for other VPS requests. Other requests are capped at 256 KiB. API errors contain an `error` string.

| Owner path under `/api` | Input or result |
| --- | --- |
| `GET /state` | Groups, people, devices, saved policy and health, network ID, control revision and optional public origin |
| `GET /georu` | `automatic`, `updating`, `fresh`, `version` (YYYYMMDD), `ranges` count, `checked_at`, `expires_at`, `next_check` (Unix seconds) and an optional `error` code |
| `/georu/refresh` | `{}` starts or joins a check. Poll status until `updating` is false |
| `/georu/auto` | `{"enabled":true}` or `{"enabled":false}` changes automatic checks for this process |
| `/georu/preview` | Numeric `ip`, `port` (1–65535), `transport` (`tcp` or `udp`). Returns a `decision` and registry `status` for the same snapshot |
| `GET /vps` | `relay_available`, `relay_bytes`, `worker_available`, [`methods`](#multiple-channels), `trial_pending`, `busy`, `active_id`, `connection`, `error`, nullable `pool`, wizard and unfinished batch `drafts` and `installations`. Each installation includes `role`, `method`, `status`, `installed`, `error`, `removal_pending`, nullable `probe_ms` and `probed_at` (Unix seconds) |
| `/vps/discover` | `server`, `ssh_port`. Returns the unverified SSH `fingerprint` without attempting login |
| `/vps/save-plan` | `server`, `ssh_port`, confirmed `fingerprint`, ordered `channels` with `port` and `method`, and `setup` with `device`, `batch`, `role` and any required `source` or `exit_id`. Include `replace_id` for an edit. Returns a new wizard `id`. Does not contact the VPS |
| `/vps/preflight` | `server`, `ssh_port`, independently verified `fingerprint`, exactly one of `password` or `private_key`, and `ports` (1–16 distinct numbers). Use `engine_channels` for the subset of [managed pairs](TRIALS.md#choosing-ports), each with `port` and `method`. The legacy `vless_ports` list remains valid on its own. Supply `source` only for a single exit port. Returns the local inventory described below |
| `/vps/trial-options`, `/vps/trial`, `/vps/trial-cleanup` | [Check options, measure one temporary channel or recover a pending trial](TRIALS.md). See `trial_pending` on `GET /vps` |
| `/vps/change`, `/vps/reconcile` | [Change or recover one installation](CHANNEL-EDIT.md) using the saved generation and SSH fingerprint |
| `/vps/dependencies` | Same host, fingerprint and login fields. Set `plan_id` to the current wizard, unfinished batch or incomplete installation ID. Supply explicitly approved `packages` and a separate `refresh_indexes` boolean. On success check the server again |
| `/vps/install` | Same host, fingerprint and login fields plus `port`, optional `method`, `device` (boolean) and optional `role` (default `direct`). For `exit` add `source` and set `device` to false. For `entry` add `exit_id`. Pass `setup_id` for a saved wizard or `resume_id` for the exact incomplete installation. Returns `id` after verification |
| `/vps/batch` | Same host, fingerprint and login fields. Set `device` to false and supply `channels` with 1–16 direct channels containing `port` and `method`. Pass `setup_id` for a saved wizard or `resume_id` for an unfinished batch and repeat the same ordered list. Inspect each `status` in the ordered `results` for `ready` or `failed`. Skipped entries have a null `id` |
| `/vps/forget-plan` | Draft `id`. Removes only the saved list. Service records, encrypted keys and removal warnings remain |
| `/vps/probe` | `id` of a direct channel or entry. Authenticates TCP and UDP. Only confirmed installations can change status through a probe |
| `/vps/connect` | `id` of a ready desktop installation. One active worker per console |
| `/vps/pool` | Ordered `ids` of 2–6 distinct, confirmed, ready desktop installations and `mode` (`quality`, `priority` or `round_robin`). Returns `{"ok":true}` after worker readiness |
| `/vps/disconnect` | Set `id` to the top-level `active_id` from `GET /vps`. For a pool this stays equal to the first requested UUID through startup, switches, outages and shutdown |
| `/vps/export` | `id` of a ready device installation. Returns `format`, `server`, `port`, and a standard Base64 `key`. AES-256-GCM keeps `waymesh-client/v1`. Other methods use `waymesh-client/v2` and include `method` |
| `/vps/remove` | `id`, `expected_generation`, `fingerprint` and either `password` or `private_key`. Emergency removal of a paired exit additionally requires `emergency_entry_id` and `emergency_entry_generation`. An omitted generation defaults to 1 for older clients. |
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

The console resolves every pool UUID from its encrypted local store before requesting Windows consent. A failure to establish any path during startup fails the request. After startup, losing every path changes `connection` to `outage` for either a pool or a single channel. The worker keeps its filters and continues probing. A 120-second gap in reports also clears the connected indication. Disconnect remains available.

Only pool sessions expose a `pool` object. Its `active_id` identifies the selected channel for new connections. The ordered `channels` entries contain `id` and nullable `healthy`. The current `latency_ms` covers the active channel's authenticated TCP and UDP probes. Unknown or stale health, unavailable active IDs and missing timings are null. The console records `checked_at` when it receives a report. These reports leave the direct measurements in `installations` unchanged.

`pool.switches` is the worker's cumulative counter. `pool.history` keeps up to 20 changes observed during this session, newest first. Entries include `at` (Unix seconds), `from_id`, `to_id` and `reason`. The console classifies the change from successive reports as `selected`, `degraded`, `restored`, `failover`, the configured mode, `outage`, `stale` or `recovered`. Updates can coalesce. The history describes observed changes and can omit intermediate states.

Guest requests use `POST /api/preview` with `token`, `POST /api/claim` with `token` and a signed `claim`, and `POST /api/profile` with a fresh signed device proof. See [canonical signed bytes](../../crates/access/src/proof.rs). Keep the signing key on the device. Signatures and public keys are JSON arrays of bytes. Times are UTC Unix seconds.

### Inventory and restart behavior

The read-only inventory reports `os`, `x86_64`, `systemd`, `root`, `space`, `paths`, `busy`, `apt`, `indexes`, `missing` tools, eligible `packages`, selected `ports` and `suggested` alternatives. Each port has a numeric `port`, socket or ownership `state` and local `firewall` result. The installer repeats the inventory for the whole request. Only `free`, `owned` or a recognized `incomplete` transaction can proceed. Unknown socket state or restricted firewall access blocks installation. An unknown firewall result requires manual review. See [SSH ownership and recovery](../../crates/provision/README.md) for the checks under lock and the limits of package installation.

The first restart point is the local save after fingerprint confirmation. Input before confirmation stays in the current tab. Each draft stores `id`, `server`, `ssh_port`, `fingerprint` and ordered `channels`. An editable wizard also stores `setup` with the role and device choice. An entry wizard holds its selected exit until you edit or forget the plan or remove the exit. This local choice creates no service or permanent binding. Editing a wizard replaces its ID. A stale copy in another tab cannot approve a later version. SSH credentials, check results, package approval, index refresh consent and the connect option never enter drafts. Nothing continues automatically on startup.

After an authenticated check, starting a batch atomically replaces the wizard with an immutable ordered batch and a fresh ID before reserving its first port. A single installation replaces its wizard in the same transaction that reserves the key. If that commit fails, resume the wizard. The store binds both drafts and new installation records to the embedded relay digest. A changed binary, port order, method, fingerprint or stale resume ID blocks continuation. A draft or installation with a different embedded relay reports `relay_changed: true`. Open the original build to finish it. Older installations without a recorded digest can verify an intact service or remove it. Changing a deployed binary requires a separate deployment.

Before each SSH deployment the console commits a pending UUID, the exact identity and a sealed key. Resume checks the pinned host and scoped ownership again. Matching complete files and healthy sockets require no upload. Pending work may resume only with the same configuration. The historical `installed` flag prevents re-upload after a confirmed service disappears, even after a later failed retry. Inspect the VPS and finish **Remove** to retire the old key before starting fresh. Starting removal atomically drops that port from its draft. Other ports keep their order under a new draft ID. A successful batch clears the draft.

Each exit is `waiting` after its own SSH and local socket checks. Reserving an entry commits its `exit_id` and binds the exit to that `entry_id` in the same transaction. Both sealed keys authenticate both IDs. A `paired` exit can still have an unverified entry. A failed end-to-end check rolls back only a newly created entry. Retry that same pair after a rollback or lost reply. Removing the entry leaves a `retired` exit until separately removed. Emergency removal of an exit marks its entry `blocked` before the command runs. A lost reply leaves the exit's removal warning intact. Only confirmed exit removal establishes revocation at B. The entry record and its SSH removal procedure remain available.

## Recovery

Create a backup from the owner console. The encrypted archive includes policy, access data and saved installations. It omits sessions and unused invitations. The access crate caps the SQLite image at 256 MiB.

Installation addresses and fingerprints are visible in the live database. Relay keys are individually encrypted using XChaCha20-Poly1305 with the installation identity as associated data. An exit key is resealed once to include its assigned entry. A successful owner login derives the wrapping key via Argon2id with a separate domain and network UUID. Sign in again after a restart or restore to unlock saved keys. Preserve the owner password with your recovery materials. Changing it directly through the access library without re-encrypting keys makes them inaccessible. SSH login credentials are never saved. Restoring local state does not recreate removed services on the VPS. A stale snapshot can predate an assignment or removal. Reconcile both hosts before resuming and rotate any key whose assignment or revocation is uncertain.

Store the encrypted file in `backups/` separately from the random `recovery.key`. Preserve the latest trusted matching `checkpoints/*.json` and network UUID independently in rollback-resistant storage. The files initially share one machine, so local creation alone cannot protect against loss of that machine or compromise of its data directory. A checkpoint supplied by an untrusted archive source cannot establish freshness.

Stop the original instance and use an unused destination with an existing private parent directory.

```text
vpn restore --data-dir NEW_DIR --archive ARCHIVE --checkpoint TRUSTED_JSON --key KEY_FILE --network UUID
vpn serve --data-dir NEW_DIR
```

The restore verifies the exact encrypted bytes, key, network and revision. A failed restore can leave an incomplete directory. Retry with a new destination. A successful restore generates a new backup key. Preserve the old key for older archives. Device profiles return HTTP 503 for 121 seconds from the start of recovery so earlier proofs can expire even with permitted clock skew. This guard survives restarts. Keep the host clock accurate and reconcile any decisions made after the snapshot before reconnecting the guest proxy.
