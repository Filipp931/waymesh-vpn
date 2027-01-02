# Editing an installed channel

Only a signed-in owner on the local console can change or reconcile an
installation. Disconnect the desktop tunnel first. The installation UUID,
SSH destination and pin, device type, service unit, executable and any
upstream binding stay fixed. A successful edit restarts the same unit once.
Restoring the old configuration after a failed switch can restart it again.

## Choosing the channel

Read `GET /api/vps`. Each installation includes the following public fields.

| Field | Meaning |
| --- | --- |
| `generation` | Starts at 1. Send this exact value with every edit or recovery request. |
| `changeable` | Eligible for editing by role, installation confirmation, payload digest and pair state. Additional conflict checks run on submission. |
| `pro_managed` | A saved Pro channel claims this host and port. Use the reviewed Pro editor. |
| `change_pending` | Either null or an object with `change_id`, `new_port`, `method` and `rotate_key`. The current public settings stay visible with status `pending`. |

Wait while `busy` is true. When a pending change remains, offer recovery.
While its outcome is uncertain, the console blocks new edits, reservations,
plan changes, probes, profile exports, connections, pools and removals.
The owner may still read the saved configuration and deployment state.

## Starting one change

Send an object to `POST /api/vps/change` with these fields.

| Field | Required value |
| --- | --- |
| `id`, `expected_generation` | Installation UUID and the generation just reviewed. |
| `new_port`, `method` | Desired port from 1024 through 65535 and the exact supported method name. |
| `rotate_key` | Boolean. True requests a fresh random credential. A method switch requires true. A port-only move can keep the credential with false. |
| `credential_uuid` | Optional write-only UUIDv4 with hyphens. Accepted only for `vless-tls`, `vmess` or `tuic` with `rotate_key: true`. Omit for automatic generation. The older `vless_uuid` field is accepted for VLESS only. Never send both. |
| `acknowledge_profiles` | Boolean. A device edit requires true because previously exported profiles need replacement. |
| `fingerprint` | The independently confirmed SHA256 SSH fingerprint. |
| `password` or `private_key` | Exactly one fresh root login credential for this operation. |
| `pro` | For a managed installation, supply `{version, channel_id, action: "keep"}` from the saved [Pro review](PRO.md). Omit otherwise. |

The owner can rotate a key without changing the port or method. A port
move alone keeps the original key. Rotate it when retiring a credential.

Direct desktop channels can switch among all
[supported methods](README.md#multiple-channels). A rotation replaces
the complete pair. TLS and QUIC get a new private CA, server name,
certificate, server key and device credential. WireGuard gets new keys
for both peers. TUIC always gets a new password even with an explicit UUID.
In both editors, **New UUIDv4** appears only while rotating a method
marked `custom_uuid` in the owner catalog. Leave the field blank for
automatic generation. Otherwise supply a securely generated, unused
UUIDv4 in the RFC 4122 variant. The editor sends it as `credential_uuid`
only with that change. Changing methods, cancelling rotation, submitting
or closing the dialog clears the field. The server rejects the current
bearer and the installation ID. It cannot verify the randomness of an
owner's input. Never persist a bearer in the browser, a draft or Pro.
The API never returns it.

A port-only move preserves the entire credential on both sides. Check the
displayed inbound transport for the target port in UFW and at the provider.
Shadowsocks needs both TCP and UDP. The other methods need one listener.
Both application probes still have to pass after a change.

The Shadowsocks 2022 editor supports direct channels and entry A with an
already confirmed, exclusively bound exit B. Both the old and new entry
configurations reference the same upstream. Probes always go through A.
Device profiles and both hops of a pair support only Shadowsocks.
An exit has no independent edit path. Replace a bound pair together.
Resolve conflicting drafts, pending trial cleanup, unknown or mismatched
relay versions and unconfirmed deployments before editing. The server
checks ownership, platform requirements, ports and firewall under its lock.
The change action never installs packages or replaces the executable.

## Recovering and reading the result

On a timeout or a lost response, refresh `GET /api/vps`. If a pending change
remains after the operation finishes, send `POST /api/vps/reconcile` with
`id`, the pending `change_id`, `expected_generation`, `fingerprint` and one
fresh SSH login. Use the same build. Recovery uses the existing journal.
It can restore an interrupted switch or confirm the already committed
version. It never uploads another candidate. If the result remains uncertain,
inspect the reported SSH or host issue and retry recovery with the same IDs.

Both operations return `{id, outcome, generation, verified, profiles_invalidated}`
on a confirmed commit or rollback. The outcome is `committed` or `reverted`.
The change requires authenticated TCP and UDP probes before commit.
Recovery tests the confirmed endpoint again. Rollback tests the previous
endpoint. If `verified` is false, the confirmed version is saved as failed
and cannot be used until a successful check. Export fresh device profiles
after a verified commit with `profiles_invalidated` set.

Before removing a channel, refresh `GET /api/vps`. Send its current
`generation` as `expected_generation` to `POST /api/vps/remove`.
Emergency removal of an exit also requires the paired entry's ID and
generation in `emergency_entry_id` and `emergency_entry_generation`.
Omitting a generation is accepted only for generation 1. A stale request
fails before SSH authentication even when only the key changed.

A refusal or an uncertain result returns an HTTP error. Refresh state even
after a refusal. Every resolved journal entry consumes one generation,
including rollback and confirmed refusals. A stale request cannot start
another switch. Validation errors before journal creation leave it unchanged.

## Storage and transport boundaries

The vault seals the candidate before SSH mutation. Its associated data
includes the change ID, generation, digest of the old ciphertext, target
identity, rotation choice and any Pro version and channel reference.
The journal never stores SSH credentials. The normal installation uses its
original descriptor encoding, including the omitted legacy AES-256 method.
SQLite commits the selected settings, generation, probe result, journal
removal and backup revision together. A Pro commit also updates the named
channel and board version atomically, preserving groups and rules.

The transport boundary is in `src/vps/change.rs`. `Operation::prepare`
generates or moves credentials, `load` reconstructs the exact old and new
server configurations, and `execute` calls the pinned provisioning API.
Additional protocols require their own vault encoding, validated configuration,
port-move and rotation behavior, and authenticated end-to-end checks for
both traffic types. Only expose combinations supported by provisioning,
the worker and the relevant device profile format.
