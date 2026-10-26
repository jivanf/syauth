# Android vault runtime attachment review

## Scope, assets and actors

Extends the S-022 channel and DEV-007 models. Scope: Android persisted-enrollment
selection, coordinator lifetime and response-time authorization. Assets: transient
vault response, pinned TLS identities, confirmed bond and enrollment. Actors:
radio/relay attackers, another local app, phone thief and compromised app/OS.
Android's private storage/Keystore and native TLS remain trust boundaries.
No new pairing transport, cryptographic primitive or PAM fallback is introduced.

## STRIDE matrix

| Element | Spoofing/tampering/elevation | Disclosure | Denial/repudiation |
|---|---|---|---|
| Runtime enrollment loader | Exact peer and phone identity; complete metadata equality on recheck | No private key read until TLS OPEN | Missing/corrupt records disable vault only |
| TLS storage handoff | Complete encoded enrollment as AAD; alias derived from vault alias | Callback buffer wiped; native ownership unchanged | Missing key fails, never regenerated |
| Coordinator | Current enrollment checked before packet, prompt and response | No payload queued after tested revocation | Fixed deadline; stopped client closes session |
| Startup factories | Both activity and resurrected service use the same loader | Application context, no Intent payload | Vault failure leaves PAM client startup intact |
| BLE, bond store, pairing UI, PAM, CLI and system configuration | Existing parent findings unchanged | Unchanged | Unchanged |

## Canonical abuse paths

Relay: still requires vault biometric; no distance proof. Replay: existing native
TLS/token/request checks unchanged. Pairing MitM and rogue bonding: saved metadata
does not replace explicit enrollment consent, which remains an open gate. PAM
configuration: unchanged. Phone theft: no vault operation without fresh hardware
biometrics. Root extraction: DEV-006/007 residual limits unchanged. Denial-of-unlock:
malformed/removed enrollment fails closed, password recovery retained. Tracking:
no advertisement change. Timing: complete metadata compared with MessageDigest;
no new secret comparison or signature implementation.

## Findings and tests

| ID | Severity/status | Evidence and required closure | Owner |
|---|---|---|---|
| R1 | High/mitigated at host-test scope | Native TLS test revokes after request delivery and rejects pending completion without queued response. Runtime tests observe actual bond removal, identity replacement and corrupt metadata. | S-022 |
| R2 | Medium/mitigated at host-test scope | Managed-client test verifies one active coordinator, closure on stop and fresh creation on restart. | S-022 |
| R3 | High/open integration gate | Enrollment provisioning, live BLE, service restart and phone-loss recovery still require actual deployed tests. Documentation-only until enrollment exists. | S-022 |

## Residual risks

Filesystem checks are not atomic with external file mutations or already queued
radio writes. A silent change while the prompt is displayed is checked upon
response or subsequent packet; the fixed deadline bounds an otherwise idle prompt.
No rollback-resistant storage or complete durable revocation is claimed. App/OS
compromise can observe transient plaintext after genuine approval as in the parent
model. Missing metadata never authorizes enrollment implicitly.
