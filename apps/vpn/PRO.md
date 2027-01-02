# Pro board

The board holds the owner's intended desktop configuration. Saving, opening
and reviewing it are local operations. The board contains addresses and SSH
fingerprints. Treat the local database and its backups as private.

## Drafts and revisions

- `GET /api/pro` returns `{version, plan}`. An empty board starts at version 0.
- `POST /api/pro` takes the same object. Supply the last version read. The
  server commits the document, its next version and the backup revision in
  one SQLite transaction. Reload after a conflict. An unfinished draft can
  be saved with empty fields, missing references and no deployment approval.
- `POST /api/pro/review` takes `{version}` for a saved plan or `{version, plan}`
  for a candidate. Only a saved version can authorize a Pro operation.
  All three routes require an active local owner session.

Schema 1 uses four arrays. IDs are unique across the board and contain up to
64 ASCII letters, digits, underscores or hyphens. The body limit is 96 KiB.

| Array | Limit | Fields |
| --- | ---: | --- |
| hosts | 64 | id, name, server, ssh_port, fingerprint, optional zone and zone_source |
| channels | 128 | id, name, host_id, port, method, role, exit_id for entries |
| groups | 64 | id, name, mode, channels in preferred order |
| rules | 128 | id, kind, group_id, value for a domain |

One host may serve several distinct channel ports. Enter a public IPv4
address and independently verify the SSH fingerprint. Zone labels do not
affect authorization. A direct channel has no peer. Each entry names one
exclusive exit on another server. The board references channel IDs. The
installer receives only the corresponding verified installation UUIDs.
Exit source addresses come from the entry host.

The editor lists the methods from `GET /api/vps` for direct desktop
channels and marks experimental options. Entries and exits use only
methods marked `cascade`, currently the three
[Shadowsocks 2022 ciphers](README.md#multiple-channels).
For a managed engine method, include the exact reviewed `{port, method}` in
`engine_channels` on `/api/vps/preflight`. For
Shadowsocks omit this list. Each group can mix desktop methods. The
board stores only the method and other public settings. The vault owns
the private credentials.

Choose one to six distinct direct or entry channels per group. The default
rule selects the Windows group. One member uses the single connection path.
For a pool, `priority` uses the listed order, `quality` uses worker assessments,
and `round_robin` rotates the preferred channel periodically. A domain rule is
preview-only. Review lists its ID in `preview`. It never changes live traffic
or the separate policy simulator.

## Host inventory

The local owner can check one saved host before completing the rest of the
board. Discover the host fingerprint without credentials. Compare it with
an independent source such as the provider console and save the confirmed
fingerprint first. Both SSH actions require a disconnected desktop tunnel.

- `POST /api/pro/access` accepts `version`, `host_id`, `server`, `ssh_port`,
  `fingerprint` and either `password` or `private_key`. It rechecks the saved
  host and pin, authenticates once as root and runs `id -u`. A successful
  `{"ok":true}` confirms that command ran with UID 0.
- `POST /api/pro/key` requires the same fields and one `public_key`.
  This separate action grants persistent root access to the holder of the
  matching private key. See [the key restrictions](../../crates/provision/README.md#owner-ssh-access).
  Success includes `status` equal to `added` or `unchanged`. Check a new
  login independently before relying on the key.
- `POST /api/pro/zone` accepts a single `server` IPv4 string and consults
  the local [RIPE NCC cache](../../crates/geo/README.md#registration-hints).
  It returns a country code and `source` equal to `registry`, or null for
  both fields when unavailable. The owner can edit the label.

None of these endpoints stores credentials or edits the board. The key
action writes only the supplied public key on the selected VPS.

## Choosing direct channels

Select **Channel** and choose a VPS. New direct channels default to **Auto**.
You can start with one saved host and no channels, groups or rules.
**Choose automatically** reads the SSH fingerprint. Compare it with the
provider console before confirming. The console saves the pin if necessary.
The editor and the root login dialog show the [Auto methods](TRIALS.md)
marked `auto` in the owner catalog and the expected upload to the VPS.
Each trial sends one copy of the relay (`relay_bytes`), excluding SSH
overhead and any later installation. **Test selected** checks ports on the
VPS over SSH and compares the methods on temporary listeners. Waymesh can
use suggested ports and reuse a port between trials.

Turn off **Auto** for manual control. Set a port and method for one channel
or use **Add backups manually** to prepare a pool without measurements.
**Preliminary trials** starts with the chosen method followed by the other
Auto choices. Waymesh checks the starting port and alternatives separately
for each required listener type. Shadowsocks needs both TCP and UDP. The
other methods need one TCP or UDP listener. A busy port or a restrictive
UFW rule for one type can leave another type available on that port.
If any Auto method lacks a usable port, no trial starts. The table leaves
those rows unchecked. Change the ports or test a smaller selection.
An unknown UFW status gives no assurance of reachability. Check the
provider's inbound rules separately.

Select up to thirteen distinct port and method pairs. You can compare the
same method on different ports. **All methods** and **Auto** reset the
table to one row per method, preferring the primary over a backup and a
backup over other duplicates. Neither button starts a trial. Review the
selection and upload size, then choose **Test all** for thirteen trials.
Waymesh checks new port and listener combinations before starting the
series. The server repeats the inventory for each attempt.

The [trial table](TRIALS.md) shows TCP and UDP application measurements.
The best complete result is selected as primary, with successful backups
on distinct ports in score order. Choose another primary, exclude rows or
edit the parameters and test again. Changing a port or method clears that
row's measurements. Each new comparison requires a fresh SSH login and
discards all previous scores. Explicit choices survive for unchanged
pairs that pass again. Saving tested channels requires at least one
complete result and confirmed cleanup. Waymesh rechecks status before
saving. A failed comparison never selects an untested fallback.

Close the dialog to stop after the current attempt. After interruption or a
lost response, use **Refresh status** on the board. Wait for in-flight work
to finish, then use **Retry cleanup** for each pending trial. Recovery
requires independent SSH confirmation and a fresh login. It can only remove
the recorded temporary service. The owner may also recover after a restart.

**Save to draft** records the chosen direct channels and their order. A new
pool uses priority and becomes the Windows default if none exists. Choosing
an existing pool keeps its mode and appends the selection. When editing an
existing direct channel, the primary keeps its ID and position in that pool
and backups follow it. Other memberships and domain rules are retained.
The board stores neither measurements nor temporary service IDs.

## Owner workflow

1. In **Pro**, enter a VPS IPv4 address and SSH port. The zone field previews
   the IP registration country from the local cache when available. Leave
   the field blank to use that hint or enter your own zone before saving.
   The country may differ from the server location. **Check IP zone** lets
   you preview and explicitly apply a new hint later.
2. Select **Check SSH**. Compare the entire fingerprint with the provider
   console before entering a root password or an unencrypted private key.
   A mismatch stops the login. **SSH key** repeats the check, verifies the
   current root login and asks for approval to append one public
   `ssh-ed25519` key without options. Test the new login separately.
3. Open **Review plan** and select **Deploy**. Confirm the fingerprint for
   each channel. Waymesh checkpoints new settings locally before requesting
   SSH credentials. It checks the server before offering an install.
   Approve missing packages and any APT index refresh separately.
4. An error stops the sequence. Check the VPS and any pending cleanup,
   refresh the review and explicitly resume with a fresh login. Closing the
   dialog clears the login. It does not undo completed changes.
5. **Connect Windows** shows the default group. Choose **Connect**, respond
   to Windows, then check the live status and disconnect on the **VPN** tab.
   Domain previews have no effect on the tunnel.

## Applying a reviewed plan

Review is offline and deterministic. Resolve all `issues` before applying.
A valid response gives ordered `steps`, exits first. `keep` means an existing
confirmed local identity matches. It provides no current evidence about the
remote host. Use a fresh pinned SSH preflight for each server and port.
A direct or entry probe checks both transports. Never probe an exit directly.

To [edit an installed channel](CHANNEL-EDIT.md), select **Edit on VPS**
on its reviewed `keep` step or in the channel dialog. Confirm the pin and
provide a fresh SSH login. A method change requires rotation. VLESS,
VMess and TUIC rotations can accept a new write-only UUIDv4 or generate one. When
a change is pending, choose **Recover channel** on the board and sign in
again to reconcile that operation. Leave the old values in the
board until the operation finishes. A confirmed change commits the new
port and method together with the installation, preserving the channel ID,
group membership and routing rules. A rollback keeps the prior board.

Pass `pro: {version, channel_id, action}` on the existing VPS operations. The
server verifies the current saved board and actual identities under the VPS
operation lock. Review again after each change. A stale version, different
port, fingerprint, method, role, binding or setup prevents execution.

| Step | Explicit operation |
| --- | --- |
| create | Save a single desktop wizard checkpoint with `/api/vps/save-plan`. |
| resume | Call `/api/vps/install` with that exact setup_id or the unfinished installation_id as resume_id. |
| verify | Recheck a previously confirmed desktop channel using `/api/vps/probe`. |
| keep | Retain the identity and verify current remote state separately. |
| blocked | Inspect the conflict and resolve it before retrying. |

Each installation repeats the pinned preflight. Package changes require the
dedicated action and separate consent. Stop on any refusal or uncertain
result. A new review can resume a partial deployment without reinstalling
confirmed services. Extra IDs are informational only and are suppressed
while a tunnel is active. The board never deletes or repurposes services.

When the saved default group is confirmed, `connection` provides the ordered
UUIDs and mode. Pass `pro: {version, group_id}` to the ordinary connect or
pool endpoint. Connecting requires explicit Windows consent. Only worker
status can confirm readiness. Neither a review nor a successful probe starts
the tunnel.
