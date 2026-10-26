# DEV-007 phone TLS storage review

## Scope, assets and actors

Scope: separate phone TLS private-key ciphertext and Android StrongBox wrapping
key, within the S-022 enrollment. Assets: TLS impersonation capability, ciphertext
integrity and separate vault key's biometric gate. Actors: radio/relay attackers,
phone thief, malicious local app, compromised syauth process and compromised OS.
Other apps must be excluded by Android's app-storage and Keystore isolation;
OS/process compromise is outside that boundary. Existing PAM/bond keys are unchanged.

## STRIDE matrix

| Element | Spoofing/tampering/elevation | Disclosure | Denial/repudiation |
|---|---|---|---|
| TLS identity file | GCM authenticates version, alias and full enrollment | Ciphertext only, no-backup directory required | Bounded reads, malformed input fails; no secret logging |
| Wrapping key | Separate namespace and checked StrongBox policy | Non-exportable AES-256 handle | Missing key never regenerated on read |
| Enrollment write | Existing key/files refused | Input wiped on every exit | Partial state requires explicit recovery |
| Native handoff | Existing pinned TLS policy remains required | Decrypted callback buffer wiped | Consumer failure also wipes |
| BLE, bond store, pairing, PAM, CLI, system configuration | Parent channel findings unchanged | Unchanged | Unchanged |

## Canonical abuse paths

Relay: not distance-bounded; fresh vault biometric remains required. Replay:
transport policy unchanged; GCM file integrity is not rollback protection.
Pairing MitM/rogue bonding: provisioning consent remains an open gate; storage
construction is not consent. PAM misconfiguration: unchanged. Phone theft:
wrapping key needs no biometric by explicit approval, but separate vault key does.
Desktop root extraction: existing DEV-006 limit remains. Denial-of-unlock:
missing/corrupt identity fails closed with independent password recovery retained.
Tracking: no advertising changes. Side channels: AES-GCM uses the platform
provider; no new comparison of secret key bytes is implemented.

## Findings and evidence

| ID | Severity / status | Evidence and closure | Owner |
|---|---|---|---|
| P1 | High / accepted risk | Compromised running app can decrypt TLS identity without biometrics. User explicitly approved in call_7c875befc1424ef89a99d56e1164649c. TLS identity alone does not remove vault CryptoObject gating. | DEV-007 |
| P2 | High / mitigated at device-test scope | VaultTlsStorageTest passed on Pixel 7a API 36 with real StrongBox policy, reopen, tampering, wrong AAD, no overwrite and wiping after consumer error. Biometric roundtrip and four vault-key policy checks also passed on the same installed app. Does not prove service wiring. | S-022 |
| P3 | High / open integration gate | VaultRuntime now binds the full enrollment, uses noBackupFilesDir and creates the existing validating native TLS session. Both startup paths attach it. Provisioning and live service verification remain open. | S-022 |
| P4 | Medium / open recovery gate | Metadata/file deletion alone is not revocation. Revoke hardware wrapping key plus trusted enrollment and cancel sessions; live crash/recovery tests remain required. | S-022 |

## Accepted residual risks

DEV-007 accepts transient app-readable TLS private keys, not plaintext storage of
vault keys or master passwords. Runtime/provider copies are not guaranteed erased
by wiping caller-owned JVM arrays. AtomicFile does not provide rollback-resistant
storage. Root/OS compromise, radio jamming and recovery access remain the parent
model's limitations. No new advisory suppression or hardware downgrade is allowed.
