# Threat model: S-022 persistent vault unlock

## 1. Scope

In scope: new native Bitwarden persistence, root verifier IPC, BLE stream,
shared Rust TLS policy, Android enrollment/biometric key use and recovery.
Existing PAM behavior is not replaced. Kernel, BlueZ, Android OS/TEE and a
legitimately unlocked Bitwarden process are trusted boundaries, not defended
against arbitrary compromise by this feature.

## 2. Assets and actors

Assets: vault unlock key, phone hardware AES key, encrypted blob, account/host
binding, peer identity, request nonce, biometric consent and recovery credentials.
Actors: passive recorder (including future quantum decryption), active radio
attacker, relay operator, other desktop UID, same-UID malware, root attacker,
phone thief, desktop thief, and an operator making a recovery mistake.
Boundaries: BLE, local IPC, native/renderer IPC, Kotlin/Rust, hardware Keystore,
and persisted storage. After legitimate decryption desktop malware may steal keys.

## 3. STRIDE matrix

| Element | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| BLE/TLS | V1 | V1 | V5 | V1 | V5 | V1 |
| Bond/enrollment store | V2 | V2 | V5 | V3 | V5 | V2 |
| Pairing UI | V2 | V2 | V5 | V2 | V5 | V2 |
| PAM | unchanged | unchanged | V5 | V3 | V5 | V4 |
| CLI/IPC | V4 | V4 | V5 | V4 | V5 | V4 |
| Android | V2 | V3 | V5 | V3 | V5 | V3 |
| Configuration | V4 | V4 | V5 | V3 | V5 | V4 |

## 4. Canonical abuse paths

1. Relay: not distance-bounded; fresh explicit biometric consent is required.
2. Replay: TLS records plus application request binding; integration unverified.
3. Pairing MitM: explicit LESC/OOB and authenticated enrollment; unverified for TLS.
4. Rogue bonding: no automatic enrollment or trust-on-first-use; unverified.
5. PAM misconfiguration: unchanged; password fallback must remain available.
6. Phone theft: hardware AES authentication per operation; verified with synthetic
   data and real fingerprints on device, not yet connected to vault enrollment.
7. Root extraction: hardware key nonexportable; unlocked desktop keys remain exposed.
8. Denial of unlock: preserve conventional unlock; bound protocol resource use.
9. Tracking: retain existing rotating advertisements; traffic timing remains visible.
10. Timing channels: library cryptography only; no custom secret comparisons.

## 5. Findings

| ID | Severity | Path / required mitigation | Status / owner |
|---|---|---|---|
| V1 | Critical | Recorded vault-key transfer decrypted later, downgrade or impersonation; require hybrid TLS, authenticated peers and negative tests | Open, S-022 |
| V2 | Critical | Attacker substitutes enrollment recipient; bind certificates to confirmed identities and account/host | Open, S-022 |
| V3 | Critical | Desktop blob or stolen phone releases key without consent; hardware AES and verified CryptoObject gate | Open, S-022 |
| V4 | High | Another UID/request receives plaintext; OS credentials and connection-bound responses | Open, S-022 |
| V5 | Medium | Flooding, partial frames, stale approval or missing audit evidence; bounds, timeout, serialization and secret-free events | Open, S-022 |

## 6. Test mapping

V1: shared channel tests must prove hybrid negotiation and rejection of classical
peers, untrusted peers, tampering and record replay. V2–V5: deployment gates in
JOURNEY-S-022; not implemented or claimed mitigated. These are design-only findings
until their respective runtime tests are added, not permission to ship.

Checkpoint: `crates/syauth-core/tests/vault_tls.rs` has 16 passing tests for V1,
including real mutual TLS, downgrade rejection, substituted certificates,
tampering and record replay. This mitigates those cases at the shared-library
boundary only. V3's StrongBox creation/nonexportability/unauthenticated-use
denial is verified by `VaultHardwareCapabilityTest` on Pixel 7a. Full findings
remain open pending BLE/IPC integration, enrollment and biometric success tests.

Stressors: phone loss, reboot, key invalidation, new biometric enrollment, BLE off,
radio loss, fragmentation, malicious sizes, concurrent requests, replay, clock
skew, certificate expiration, dependency updates and interrupted enrollment.

The BLE-fragment checkpoint adds bounded 61–512 byte values, 16-byte transaction
tokens, independent directional sequences, 64 KiB/4096-packet budgets and a fixed
60-second deadline. Ten packet tests pass under Miri, and the packaged phone
native implementation passes a framed TLS exchange through an ADB test bridge.
OPEN is untrusted routing, never consent; only TLS-authenticated, locally bound
requests may trigger hardware operations. CANCEL can deny service but cannot
approve or release secrets. The existing bond-derived public-input value is
not used as a confidentiality or fragment-authentication key. GATT callbacks
must still enforce enrolled-link selection and propagate disconnects; these
runtime requirements remain open, so V1/V2/V5 are not closed by framing tests.

## 7. Residual risks

### Enrollment metadata checkpoint

`vault_enrollment.rs` rejects unsafe file ownership, writable ancestors, symlinks,
hardlinks, non-regular files and oversized or ambiguous public metadata. TLS setup
requires an existing secret-backend key matching the host certificate and pinned
phone roots; there is no private-key JSON field or file fallback. V2 remains open:
root-owned bytes are not proof of user-confirmed enrollment, and provisioning,
revocation/reload races and durable secret-backend initialization are unverified.
The file guard tests use real filesystem objects; no root service installation
or successful live enrollment is inferred from them.

### Local authorization checkpoint

`crates/syauth-presenced/src/vault_authorization.rs` checks kernel Unix-socket
peer credentials before reading request bytes, applies a fixed three-second
read deadline, matches the requested account to trusted enrollment metadata,
and constructs binding/request IDs inside the verifier. Tests use real socket
pairs; another UID/account and malformed payloads are rejected. There is no
root-UID bypass of the selected enrollment's UID check.

`vault_ipc.rs` uses a separate bounded binary format, not the PAM request types
that are logged with Debug. It rejects unsupported sizes before payload reads,
owns sensitive buffers with Zeroizing, emits no backend diagnostics and gives
failure responses no payload. Client decoding checks success sizes against the
requested operation. These are library-boundary mitigations for V4/V5 only.
The root-owned metadata loader is implemented separately, without live provisioning.
`VaultService` connects socket authorization to the actual hybrid TLS exchange;
synthetic integration tests simulate only the radio and phone approval. Extra input
and write-half closure cancel without response payload. Transport tests prove
cancellation wins a queued valid response and cleanup respects both deadlines.
Listener permissions/concurrency, live enrollment and BLE/IPC registration,
phone approval wiring and native Bitwarden integration remain open;
the findings are not closed and this is not deployment authorization.

No protection against a compromised endpoint after authorized unlock; no secure
distance measurement; classical identity signatures; radio jamming; traffic
analysis. Do not claim these are removed by hybrid key exchange. Master-password
and independent account-2FA recovery remain necessary. No weakened fallback may
silently replace the hardware gate or hybrid channel.
