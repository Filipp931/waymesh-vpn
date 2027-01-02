# Pro board

- Read `apps/vpn/AGENTS.md` before editing. The board is an owner-only desired configuration. Keep it separate from live state and policy simulation.
- Use typed object-only inputs. Never store SSH credentials, approvals, bootstrap material or relay keys in the board. Update its version and the backup revision together.
- Never infer ownership or reachability from the desired configuration. Review must be deterministic and offline. Preserve permanent pair bindings, fingerprints and the distinction between unverified and confirmed installations.
- Recompute the saved plan under the existing VPS operation lock before accepting Pro requests. Use the existing pinned operations, vault and worker for execution. Never auto-remove, auto-connect or treat preview rules as live.
- A managed channel edit requires a matching reviewed keep step. Preserve channel IDs, groups and rules. Apply the saved version check and board update in the same transaction as the installation change.
- Bind the reviewed engine protocol to preflight and installation even when two methods share the same socket type. Only direct desktop channels support managed engine pairs. Keep all private material in the vault.
- Test with synthetic state in isolated Linux Docker. Do not contact a VPS, invoke UAC, load drivers or alter host networking.
