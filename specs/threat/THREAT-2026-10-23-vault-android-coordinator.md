# S-022 Android approval coordination

## Scope, assets and actors

Extends [the channel model](THREAT-2026-10-22-vault.md). Scope: native TLS-to-Kotlin
request handoff, in-memory registry, notification and foreground hardware approval.
Assets: transient vault key, ciphertext, enrollment binding and hardware key handle.
Actors: radio attacker, relay operator, malicious local app, phone thief and
compromised endpoints. Android/Keystore/kernel compromise remains outside the
protection boundary. Persisted enrollment provisioning is not implemented here.

## STRIDE matrix

| Element | Spoofing / tampering / elevation | Disclosure | Denial / repudiation |
|---|---|---|---|
| BLE / TLS handoff | Actual pinned native TLS; exact enrollment comparison | Only TLS packets leave coordinator | Fixed deadline, disconnect cancellation |
| Registry / intent | Single-use random token, non-exported activity | No payload or key in Intent | One outstanding approval; stale token closes |
| Hardware approval | CryptoObject, fresh strong biometric, no PIN bypass | Snapshot/result buffers wiped | Missing key fails; no automatic key recreation |
| Notification | Explicit component, immutable PendingIntent | Trusted host label only | Cancellation removes notification; OS may suppress foreground launch |
| Bond store, pairing, PAM, CLI, configuration | Unchanged; parent findings apply | Unchanged | Unchanged |

## Canonical abuse paths

Relay: not distance-bounded; fresh biometric still mandatory. Replay: TLS/request
binding plus single claim and completion. Pairing MitM and rogue bonding: not
resolved by this coordinator; explicit enrollment gate remains open. PAM stack
misconfiguration: unchanged. Phone theft: hardware biometric gate remains, but
new UI still requires device verification. Root extraction: unchanged DEV-006
residual exposure. Denial-of-unlock: radio cancellation/timeout fails closed;
independent password recovery retained. Tracking: advertising unchanged; the
notification exposes a host label locally. Timing: binding uses MessageDigest
constant-time equality; one-use UI tokens are process-local, not crypto identities.

## Findings and test mapping

| ID / severity / status | Path, mitigation and evidence | Owner |
|---|---|---|
| A1 / high / mitigated at host-test scope | Wrong enrolled context reaches prompt; exact binding rejection tested with real native TLS in VaultCoordinatorNativeTest | S-022 |
| A2 / high / mitigated at host-test scope | Disconnect followed by late approval; cancellation and one-shot completion reject response in native and approval tests | S-022 |
| A3 / medium / mitigated at JVM scope | Reused Intent prompts again; one-use registry and stale activity tests | S-022 |
| A4 / high / open, deployment gate | Persisted identity provisioning and live service attachment absent; do not enable persistent unlock until explicit enrollment and live tests pass; documentation-only integration gate | S-022 |
| A5 / medium / open, device gate | Android suppresses launch or hardware prompt; actual device tests required, notification fallback remains; documentation-only until device connected | S-022 |

## Residual risks

### Public enrollment storage extension

Additional assets are public certificate pins, hardware key alias and prompt
labels. `VaultEnrollment` bounds and copies all fields, rejects malformed/trailing
encoding and uses exact peer identity matching. `VaultEnrollmentStore` bounds
file reads, requires the confirmed phone public identity on load/save, uses
AtomicFile and refuses silent replacement, including partial-file remnants.
Tests exercise actual temporary files and reopening, corruption, wrong bonds,
truncated/oversized records and native TLS use of a decoded record.

An app/OS attacker with write access to private app storage can replace public
metadata; this is not an authenticated enrollment exchange or protection from
endpoint compromise. Production must obtain explicit enrollment confirmation and
use no-backup storage. Missing metadata or a different phone identity must not
generate new private/hardware keys automatically. A4 remains open: no production
service attachment, consent UI, TLS private-key persistence or revocation workflow
is supplied by this public store. Atomic deletion is not claimed as cryptographic
revocation. No existing hardware key or deployed enrollment was changed.

Already queued radio bytes cannot be recalled. "Approval sent" is not desktop
receipt. Android process compromise can observe transient plaintext after a genuine
approval; wiping JVM arrays cannot guarantee absence of runtime/provider copies.
No claim of complete PQ authentication, relay distance proof, or protection from
root/OS compromise. These are inherited limits, not newly relaxed requirements.
No new security exception or master-password fallback removal is introduced.
