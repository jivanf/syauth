# S-022 daemon registration and startup review

## Scope, assets and actors

Extends the [channel model](THREAT-2026-10-22-vault.md) and
[retirement review](THREAT-2026-10-23-vault-retirement.md). Assets: TLS identity,
immutable vault/account/UID binding, transient vault payloads and password recovery.
Actors and trust boundaries remain unchanged: local radio peers, same/different-UID
processes, root and phone/desktop thieves; root/kernel compromise is outside the
protection boundary. New code connects validated metadata to BlueZ registration
and the per-UID Unix listener. Android enrollment/UI and deployment remain open.

## STRIDE review

| Element | Spoofing/tampering/elevation | Disclosure | Denial/repudiation |
|---|---|---|---|
| Startup configuration | Root file checks, exact active-bond public key, pinned certificates | Wiping credential loader; no secret log fields | Rejection disables vault, emits opaque error |
| BLE registration | Fixed enrolled address and peer ID; TLS still authenticates every request | No PAM frame carries vault material | Serialized add/remove/rebuild; retired endpoints cannot revive |
| Endpoint follower | Immutable enrollment; only registration owner publishes | Old transactions fail after retirement | Missing endpoint returns unavailable |
| Local listener | Kernel UID check and root peer authentication in client | Mode 0600 per UID; separate protected directory | Bounded handlers; runtime exit revokes/aborts listener |

PAM, bond storage, pairing UI, Android companion and system configuration retain
the parent model's findings; no new crypto primitive or authentication fallback.

## Canonical abuse paths

Relay: not distance-bounded; fresh phone biometric consent remains required.
Replay: fresh TLS, request IDs and connection leases remain required.
Pairing MitM and rogue bonding: startup requires exact enrolled public identity;
the existing bond alone does not establish vault enrollment consent.
PAM misconfiguration: no PAM configuration changed.
Phone theft: hardware gate unchanged; live coordinator remains unverified.
Root extraction: DEV-006 exposure remains accepted, not mitigated by host encryption.
Denial-of-unlock: failed startup/registration leaves password recovery intact.
Tracking: advertisement policy unchanged. Timing side channels: no new secret
comparison; peer IDs/addresses are public metadata.

## Findings and evidence

V4/V5 remain open at deployment scope. Tests prove registration publication,
replacement retirement, owner-drop retirement, missing endpoint rejection,
real Unix/hybrid-TLS requests following a replacement, CLI flag pairing,
active-bond matching, unsafe metadata-path rejection and runtime-drop cancellation.
The existing loader tests cover actual certificate/key validation and unsafe
credential files. BlueZ is not exercised by these tests. No real vault was used.

Runtime code serializes GATT lifecycle mutations. New endpoints are published
only after BlueZ registration succeeds. Clearing/removing a registration retires
its endpoint; a failed rebuild leaves no old usable endpoint. Source inspection
supports this ordering; actual BlueZ reconnect/removal tests are still required.

## Residual risks and deployment gates

Already submitted radio bytes cannot be recalled. Abrupt termination can skip
best-effort cancellation delivery; the phone deadline remains required. A copied
enrollment file is not proof of enrollment consent. The metadata and credential
are loaded at startup, not hot-reloaded; phone-loss recovery must persist removal
and restart the service with vault startup disabled before enrolling a replacement.
Root-provisioned tmpfiles/service permissions, actual encrypted credential loading,
phone coordinator, live BLE, Firefox, reboot and recovery need runtime verification.
