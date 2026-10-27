# JOURNEY-S-022: phone-protected persistent vault unlock

## Roadmap Link

[S-022](../syauth/ROADMAP.md#step-s-022-phone-protected-persistent-bitwarden-unlock).

## 1. Journey

### Revocation persistence checkpoint — October 27

The startup admission test now saves a revoked synthetic bond to a private
directory, reloads it through `BondStore`, and confirms `confirmed_peer` rejects
the restored identity. An initial fixture failure correctly rejected directory
mode 0755; the fixture now uses required mode 0700. No production policy changed.
The separately run root test
`protected_bond_selection_rejects_unknown_revoked_and_public_files` passed with
disposable `/run` storage. CLI tests verify actual revoke-command persistence
and idempotency; orchestrator tests verify removal on reload; service tests
verify revoked connections close. These are component/fixture checks, not a
complete real-phone loss/replacement exercise.

Source tracing confirms bond-file changes feed the existing inotify reload,
which removes revoked peers; `PersistentPeripheral::remove_peer` clears and
drops their vault registration, retiring retained endpoints. On fresh startup,
`PreparedVault::load` requires the exact enrolled identity in an active bond.
Watcher failure falls back to SIGHUP, so recovery instructions must require
observing reload or explicitly restarting the verifier, not merely saving the
revoked record. The four-approval hardware test added in `f70997a` now verifies
that a disposable replacement StrongBox key rejects old ciphertext and accepts
freshly encrypted synthetic data, after deletion of the disposable original key.
The working Pixel enrollment remains intact. Root-isolated confirmation and
publication tests also passed. Retiring/replacing the installed confirmed
enrollment and the complete recovery workflow remain open; this is not evidence
of migration to a second physical phone. See `docs/vault-channel.md` for details.

### Durable-boundary fault injection

The root integration test now injects EIO and SIGKILL at every fsync boundary in
both pending preparation and confirmed publication. All 20 cases passed using
real filesystem calls and disposable TLS/account data. Failed operations retain
partial directories, retries refuse overwrite, and the original protected offer
remains unchanged. Early failures cannot load ready state or publish metadata.
Late failures may leave parseable files; only successful command completion plus
the explicit comparison decision permits deployment. Physical power-loss behavior
and actual phone/Bitwarden restart acceptance remain unverified.

### Systemd identity restoration and separate socket directory

Added an optional encrypted-credential drop-in and a root integration test using
two fresh sandboxed systemd services. The real Rust loader restored the same
disposable TLS identity into each fresh private keyring and validated the TLS
configuration. A failing live test showed that an `ExecStartPre` chmod is reset
by systemd before the main process. `VaultSocket::prepare_directory` therefore
validates and adjusts only the separate vault directory during daemon startup.
PAM stays 0700; vault directory becomes 0755; the enrolled socket stays UID-owned
0600. Actual dropped-UID probes validate accessibility, and the combined unit
template passes `systemd-analyze verify`. No installed service was changed.
Workspace gates: 596 tests passed, zero failed, 18 gated skips; all seven root
pending/systemd tests passed separately. Clippy/formatting pass; `make lint`
continues to fail only the three documented dependency maintenance advisories.

### Explicit desktop confirmation and publication

`confirm-vault-enrollment` requires a terminal and a bounded exact comparison
phrase, validates the encrypted identity before display, and rereads protected
pending/bond state after input. `PendingEnrollment::publish_confirmed` creates a
new private directory, writes the encrypted identity first and public metadata
last, synchronizes both, and refuses replacement. It never starts the verifier.
The library cannot prove human consent: the command explicitly requires the
user to compare both fingerprints and confirm the phone before answering.

The missing publication API first failed compilation. Root tests then passed
wrong digest, revoked bond, dangling symlink, duplicate destination, permissions,
and valid publication. The CLI rejects piped acceptance; its confirmation flow
rejects empty/wrong input and revocation during display before writing anything.
Synthetic success does not close real phone enrollment or service activation.
The actual command also passed under `/usr/bin/script` with a real pseudoterminal
and synthetic comparison input, publishing loadable private metadata in a
disposable root directory. Workspace tests: 596 passed, zero failed, 17 gated
skips; six root pending tests and the root CLI test passed separately. The lint
gate still fails only the three documented dependency maintenance advisories.

### In-memory pending identity validation

`vault_credential::decrypt_host_identity` restores the approved encrypted host
identity only into bounded wiping memory. `PendingEnrollment::validate_response_identity`
checks the original offer/current bond and validates the restored key against the
host certificate using the existing mandatory TLS policy. Missing APIs first
failed compilation; the real systemd credential test and all five root pending
tests then passed, including a swapped valid encrypted key and malformed phone
certificate. No keyring, active enrollment, service or phone state is changed.
Final explicit confirmation/publication and restart acceptance remain open.
Workspace verification: 595 passed, zero failed, 16 gated tests skipped; the six
credential/pending root tests were run separately and passed. `make lint` passed
clippy/formatting and failed only the three already documented dependency
advisories; no advisory was suppressed. Source commit: `9e2117d`.

### Protected response review and live phone exchange

`PendingEnrollment::review_response` checks the returned original bytes against
the root-protected host offer and current confirmed signing identity.
`syauth review-vault-enrollment` uses protected pending/bond storage and displays
the complete fingerprint only after validation. It never writes enrollment or
grants consent. Tests initially failed on the missing method; five root pending
tests and a real-command root test passed afterward. Changed binding is rejected
without output, revoked bond is rejected, and original pending bytes are unchanged.

On October 26, verified the installed phone home button and setup screen through
the actual Android UI. Prepared a disposable account offer with the real paired
Pixel, transferred only its public offer, imported it in the document picker,
and exported the phone record through CreateDocument. The comparison checkbox
was disabled before export and the confirm button remained disabled afterward
while the checkbox was unchecked. Root-protected review of the exported response
matched the phone's full fingerprint:
`57e581493bb2739cf7f83d8b1045cb8709ea073e27f6bfcbe874ac4d8fbae29a`.

Cancelled without checking comparison or confirming; the paired home screen
returned and `no_backup/vault-enrollment.bin` was absent. Removed the exact
disposable phone exports, local transfer files and root pending directory.
No fingerprint authorization, hardware-key installation, real vault operation
or service activation occurred. Actual confirmed enrollment and restart/recovery
remain open; this evidence proves the uncommitted exchange only.

### Explicit phone enrollment screen

`VaultEnrollmentActivity.kt` and `VaultEnrollmentSession.kt` connect the paired
home screen to bounded document import, one owned native draft, public-only export,
full fingerprint display and a separate comparison/confirmation action. The
activity is non-exported and does not serialize drafts into Android saved state.
Activity destruction closes the draft. Only the existing validated installer can
commit; error messages distinguish incomplete setup from successful vault unlock.

All 173 Android host tests passed without skips, including three session/reader
tests using actual native drafts. Debug app and instrumentation APKs built. Live
screen and installation evidence must be recorded separately; desktop activation,
actual vault enrollment and restart/recovery gates remain open.

Installed the debug APK on the connected Pixel with `adb install -r` successfully;
no uninstall or data clear was used. APK SHA-256:
`5bb2cc4732c933ba7886c4a6c077f0111f57275d4cb03f4cd5a45cf3e0aeac40`.
Launching syauth restored its service (`isForeground=true`, `startRequested=true`).
The screen inspection showed Android keyguard, so the user was asked to unlock
the phone before visual checking; no fingerprint authorization request was started.
Clippy/formatting passed; the documented dependency maintenance advisories remain
the failing overall lint gate.

### Explicit desktop preparation command

`crates/syauth-cli/src/vault_prepare.rs` exposes `prepare-vault-enrollment` without
activation. It requires root, checks that the supplied active metadata path has
no object, selects one confirmed bond from protected bounded storage, and checks
the selected BlueZ adapter/paired device under a deadline. It invokes pending
preparation and exports only the public offer inside the new root-owned directory.
`BondStore::from_toml` reuses existing schema/identity validation for already-read
bytes; the protected caller discards parser diagnostics instead of echoing input.

The actual CLI non-root rejection test passes without files or stdout. The help
snapshot includes the command. The new root test verifies selection, unknown and
revoked IDs, and refusal of public file permissions; its initial fixture failed
the pre-existing private-directory policy and was corrected to mode 0700. Four
opt-in root storage tests passed afterward. A separate real-command check used
the paired Pixel and current root bond with a synthetic account binding. BlueZ
selection and pending preparation succeeded; all three output files were mode
0600. The disposable directory and its files were removed afterward. No phone
enrollment or vault operation occurred. Import/consent, activation and the
original restart/recovery gates remain unverified.

Verification: 594 workspace tests passed with 14 gated skips, and four root tests
passed separately. Clippy and formatting passed; the known dependency advisories
still fail the overall lint gate. The reviewed top-level help snapshot adds only
the new preparation command.

### Root-owned pending enrollment

`crates/syauth-presenced/src/vault_pending.rs` implements the inactive storage
boundary from [the provisioning contract](S-022-enrollment-provisioning-contract.md).
It generates fresh identifiers and host TLS identity, encodes the public offer,
encrypts the private identity through the approved helper, and persists an
exclusive private directory with readiness last. Reload uses the existing strict
root-file reader and the new shared canonical offer validator. No confirmation,
command entry point, phone UI or service activation is inferred.

The initial tests failed on the absent API. Non-root rejection and three opt-in
root tests subsequently passed using disposable state and actual systemd. Tests
exercise reopen/no-overwrite, malformed/oversized files, file permissions, missing
readiness, revoked bonds, writable ancestry and concurrent one-winner creation. The shared validator passes the
Android vector and rejects every truncation and trailing data. Actual enrollment,
crash injection, deployment and restart/recovery remain open.

Implementation commit: `d773bdc`. The workspace run passed 593 tests with 12 gated
skips; the subsequently added opt-in concurrency case also passed in the separate
three-test root run. Clippy/formatting passed; the three documented dependency
maintenance advisories remain the failing `make lint` gate. No live credential,
phone state, Bitwarden data or service configuration was changed.

### Approved host credential preparation

`crates/syauth-presenced/src/vault_credential.rs` consumes a bounded Ed25519
PKCS#8 identity and calls actual systemd host encryption through pipes, under
root, with a cleared environment and opaque failure. It returns encrypted bytes
without writing a credential file or modifying the running service. The child
exit has a five-second deadline and its guard kills/reaps unfinished processes.
The source carries the existing DEV-006 marker; no new storage approval is inferred.

`tests/vault_credential.rs` tests input bounds and non-root rejection. Its opt-in
root test was explicitly run with the existing systemd host secret and a disposable
generated identity: round-trip bytes matched, wrong credential name was rejected,
and malformed/non-Ed25519 input was rejected. No key bytes were printed or written
to a temporary file. This does not verify durable credential provisioning, real
enrollment, service boot restoration or biometric vault unlock.

The root test also verifies that a modified encrypted credential is rejected
without any plaintext on stdout. It was rerun against actual systemd on October
26 with disposable generated transport identities; no credential file, phone
state, service configuration or Bitwarden vault material was changed.

October 26 gates: full workspace suite passed 591 tests with 10 opt-in/gated skips;
the new ignored root systemd test was separately run and passed. Clippy and
formatting passed. The documented three dependency maintenance advisories still
fail `make lint`; no suppression or dependency-policy change was introduced.

### Shared host-offer encoding

`encode_host_offer` in `crates/syauth-core/src/vault_enrollment.rs` emits the
phone's SYVOFR01 format using shared identity validation. Tests first failed on
the absent encoder and then on control/Unicode labels. The implementation now
matches the Android fixture exactly, rejects invalid bounds/identities/labels,
and accepts maximum permitted certificate/label sizes. This library routine has
no IO or key-generation side effect; the privileged provisioning command and UI
are still required. Certificate parsing is intentionally a native TLS boundary,
not inferred from successful public encoding.

October 26 verification: the full Rust workspace suite passed 589 tests with 9
gated skips. All five Android offer tests were rerun successfully, including the
same fixture and native draft path. Clippy and formatting passed; `make lint`
still fails on the documented dependency maintenance advisories. No new native
ABI, APK installation, credential provisioning or live enrollment occurred.

### Compare returned enrollment with original offer

The shared reader's `matches_host_offer` and CLI `inspect-vault-enrollment --offer`
require all host-selected bytes to match before displaying the response. Only the
phone TLS certificate is new; the final confirmation fingerprint still covers it.
Core tests exercise every single-byte offer mutation, length changes and a changed
phone certificate. A real-file CLI test exercises acceptance and silent rejection
of an altered offer. Both tests first failed on the missing API/CLI option.
Trusted pending-offer storage, host identity provisioning and explicit user
confirmation remain mandatory and are not implemented by this comparison.

October 26 verification: full workspace suite passed 586 tests with 9 gated skips;
the seven focused reader tests also passed after extending the changed-phone-pin
case. Clippy and formatting passed; the documented dependency maintenance
advisories remain the failing lint gate. No deployed binary, phone state or vault
material changed. The CLI is read-only and cannot itself commit enrollment.

### Public host-offer parser

`VaultEnrollmentOffer.kt` accepts the explicitly documented SYVOFR01 public
proposal without a phone certificate/private key. `VaultEnrollmentOfferTest.kt`
pins an independently encoded resource fixture, malformed/truncated/bounded
input rejection and no-write rejection of absent/different bonds or existing
enrollment. The actual native path creates a draft only after those checks,
copies its public inputs and still writes no enrollment. Host offer generation,
explicit UI import/export and the two-sided confirmation/commit remain open.

October 26 verification: all 170 Android host tests passed without failures or
skips, including the real native offer-to-draft test. Debug app and instrumentation
APKs built; neither was installed during this step. `make lint` passed clippy and
formatting and still fails on the three documented maintenance advisories. No
phone prompt, real enrollment or service change was performed.

### Verifier conversion of phone public records

`EnrollmentMetadata::from_phone_record` in the verifier maps the strict shared
reader's output to root metadata, requiring a separately supplied phone address.
Tests pin distinct account, host and enrollment fields, Bluetooth role separation,
invalid input and actual TLS certificate/key loading. It does not write metadata,
grant consent or replace the pending-host comparison requirement.

A red regression test demonstrated that the verifier accepted UID `0xffffffff`
although the Android binding and shared reader rejected it. The verifier's common
validation now rejects it too. This change affects no valid enrolled UID and adds
no new storage backend, fallback or authorization path.

Verification on October 26: full workspace run passed 583 tests with 9 gated
skips. After adding the real-certificate mapping regression, all 10 focused
verifier enrollment tests passed. Clippy and formatting passed; the three recorded
dependency maintenance advisories still fail `make lint`. No running service or
phone state was changed; actual enrollment and restart/recovery remain unverified.

### Pending phone enrollment ownership

`VaultEnrollmentDraft.kt` owns a locally generated native TLS identity until
cancellation or one commit attempt. `VaultEnrollmentDraftTest.kt` uses the actual
native library to test cancellation, mismatch, failed commit, defensive public
export and fresh identities. The installer instrumentation test also exercises
draft commit and rejection of a second commit. No private identity is exported
as part of the public record or written before the existing installer executes.
The caller must still obtain authenticated, explicit two-display confirmation.
The UI and host provisioning remain open; this is an ownership API, not enrollment.

October 26 verification: all 165 Android host tests passed without skips, including
real native TLS tests; debug application and instrumentation APKs built. The new
device draft-commit test was not run: ADB and mDNS reported no phone. No APK was
installed and no real pairing/enrollment state changed. `make lint` passed clippy
and formatting but remains failing on the documented three dependency maintenance
advisories. No new live biometric or restart claim follows from these host tests.

### Desktop public-record inspection

The desktop must independently decode the phone's complete public enrollment
record and display the same full confirmation fingerprint. The inspection command
must be read-only, bound input to 16 KiB, reject non-regular/symlink inputs without
blocking on FIFOs, reject invalid records before printing any label, and never
print certificates or input contents on error. Parsing is not certificate
validation or consent. No enrollment, key creation or daemon restart is allowed
from this command. Tests use synthetic records and real temporary-file IO.

Implementation: `crates/syauth-core/src/vault_enrollment.rs` and
`crates/syauth-cli/src/vault_enrollment.rs`; regression tests are the corresponding
`tests/vault_enrollment.rs` files. End-to-end acceptance is the built CLI accepting
the Android fingerprint vector and rejecting invalid input without side effects.

Verification: the first built-CLI test rejected the unknown command; after wiring
the reader and command, its three real-file tests passed. Six shared reader tests
cover the cross-platform vector and malformed inputs. The full workspace suite
passed on October 26 (582 passed, 9 gated skips). Clippy and formatting passed;
`make lint` still fails only on the documented zbus dependency maintenance
advisories. The top-level help snapshot was reviewed and updated for the new
read-only command. No running binary, phone APK or enrollment was replaced.

### October 26 confirmation fingerprint prerequisite

`VaultEnrollment.confirmationFingerprint()` hashes the complete public record,
including both certificate pins and all binding fields. `VaultEnrollmentTest`
pins an independently generated digest, round-trip stability and digest changes
for every accepted single-byte mutation. The initial test failed because the
method was absent; the implementation then passed the Android host suite with
native TLS enabled. This is not an enrollment UI or evidence of user consent.
The confirmation exchange, provisioning, restart and recovery gates remain open.
`make lint` still fails on the three previously documented dependency maintenance
advisories; no suppressions or dependency-policy changes were introduced.

After restarting my desktop, I want to unlock Bitwarden with my phone fingerprint
without persisting an unprotected vault key or losing password recovery.

## 2. CJM

### Phase 1: Enroll

Intent: enable persistent biometric unlock from a conventionally unlocked vault.
Actions: confirm paired identities, approve enrollment and verify hardware key.
Risks: substituted recipient, software-only key, interrupted write.
Success: only a bound ciphertext persists; repeat enrollment is explicit.

### Phase 2: Unlock after restart

Intent: unlock desktop and Firefox with one phone approval.
Actions: request unlock, inspect host/account prompt, authenticate fingerprint.
Risks: phone offline, stale response, replay, downgraded handshake.
Success: fresh authenticated channel and hardware decryption; activity closes
only after a definitive result; no plaintext survives cancellation.

### Phase 3: Recover

Intent: regain access after phone loss.
Actions: conventional unlock, revoke old enrollment, enroll replacement phone.
Risks: unavailable second factor, circular recovery secret, old blob still usable.
Success: old phone cannot unlock; new hardware key works after restart.

### Friction and Opportunity

| Friction | Phase | Opportunity |
|---|---|---|
| Repeated master-password entry | Unlock | Phone-protected persistence |
| Hidden pending approval | Unlock | Foreground prompt and definitive result |
| Lost phone | Recovery | Independent password and 2FA recovery |

### North Star Summary

Fresh biometric consent unlocks after restart; intercepted traffic and a copied
desktop blob do not suffice. Conventional access remains independently available.

## 3. UX Implementation and Assessment

All gates remain open until implementation and actual verification.

| Assessment | Acceptance gate |
|---|---|
| Time to First Value | Record enrollment and unlock behavior on device |
| Onboarding Clarity | State hardware verification and recovery requirements |
| Production-Ready Defaults | No weaker key storage or protocol fallback |
| Golden Path Quality | Desktop restart and Firefox succeed |
| Decision Load | No crypto choices in normal unlock |
| Progressive Complexity | Enrollment separate from everyday unlock |
| Error Quality | Distinguish offline, denial and invalidated enrollment |
| Failure Safety | Preserve password and independent 2FA recovery |
| Runtime Transparency | Prompt identifies host/account and closes on completion |
| Debuggability | Secret-free request outcomes |
| Cross-Surface Consistency | Firefox uses desktop integration |
| Workflow Consistency | Existing PAM remains separate |
| Change Safety | No silent replacement of bonds or PAM configuration |
| Experimentation Safety | Synthetic secrets before live enrollment |
| Interaction Latency | Measure BLE transfer and biometric round trip |
| Developer Feedback Speed | Focused tests and full Makefile gates |
| Team Scale | Tracked source and setup instructions, never runtime keys |
| System Scale | Bounded queues and reassembly |
| Right Behavior by Default | Fresh authenticated channel per operation |
| Anti-Bypass Design | Hardware CryptoObject, hybrid-only, authenticated peers |

## 4. Tests

- TC-01: Given enrolled peers, handshake negotiates TLS1.3/X25519MLKEM768/ChaCha.
- TC-02: Given a classical-only peer, handshake fails without application data.
- TC-03: Given an untrusted or absent peer certificate, handshake fails.
- TC-04: Given modified/replayed TLS records, no plaintext is released.
- TC-05: Given fragmented BLE, ordered bounded reassembly works; bad order fails.
- TC-06: Given a cancelled/timed-out request, late approval releases nothing.
- TC-07: Given copied desktop state, no unlock without hardware biometric approval.
- TC-08: Given a different account/UID/host/session, the response is rejected.
- TC-09: Given restart/reboot, desktop and Firefox unlock with fresh approval.
- TC-10: Given revoked/lost phone, password recovery and new enrollment work.

## Implementation

Android confirmed storage commit: `VaultEnrollmentInstaller.kt`, with native
certificate/key validation in `VaultEnrollment` and non-overwrite preflights in
the public-record and TLS stores. October 26 verification: 160 host tests passed;
the Pixel installer/storage instrumentation passed two tests using isolated
synthetic bonds and disposable hardware aliases. The first device regression
proved that an existing TLS file caused premature vault-key creation; moving the
TLS preflight ahead of key creation made the same test pass without altering the
existing file. The biometric roundtrip test now uses the installer and canonical
binding; its hardware approval result must be recorded separately after execution.
The installer-backed four-fingerprint test subsequently passed on the Pixel:
encryption/decryption and rejection of wrong binding/modified ciphertext all
used a hardware key created through the new installer. Test-only keys and files
were removed in teardown. No real vault enrollment was created.
Threat model: `specs/threat/THREAT-2026-10-26-enrollment-commit.md`.
`make lint` still reaches and fails the three recorded dependency-maintenance
advisories after Clippy/formatting pass. No ignores or fallback removals were added.

Local TLS identity creation: `crates/syauth-core/src/vault_identity.rs` and
`crates/syauth-mobile/src/vault_identity.rs`. Freshness, single-use and concurrent
handoff tests accompany a real mutually authenticated hybrid TLS test using
generated identities. Android `VaultTlsStorageTest` exercises a disposable native
identity through encrypted StrongBox storage and reconstructs a native session.
This does not close explicit enrollment, live vault exchange or recovery gates.
Threat review: `specs/threat/THREAT-2026-10-26-vault-identity.md`.

October 26 identity verification: `make test` passed 573 tests (nine gated
skips); all 158 Android host tests passed, including four native TLS tests.
All four Android native ABIs and Kotlin bindings were rebuilt together. The
Pixel 7a received both APKs via `adb install -r`, preserving app data.
`VaultTlsStorageTest` passed with the generated disposable identity, StrongBox
storage, reopened native session, tampering/wrong-AAD rejection and cleanup.
App APK SHA-256: `df5f30b95eb3adc92ea24515b3dff76feb9a221d82ed01a7e463d929d89ae65a`.
Clippy and formatting passed; `make lint` still fails the three recorded
RUSTSEC-2026-0370/0371/0372 maintenance advisories. No advisory was suppressed.
FFI review: `specs/audits/FFI-2026-10-26-vault-identity.md`.
The installed identity-generation build also passed the four-fingerprint
`VaultBiometricRoundTripTest`: disposable data roundtrip, wrong binding and
modified ciphertext rejection. This is hardware regression evidence, not a
completed enrollment or live Bitwarden unlock.

Protocol: `docs/vault-channel.md`. Shared policy: `crates/syauth-core/src/vault_tls.rs`.
Tests: `crates/syauth-core/tests/vault_tls.rs`.
Android native session: `crates/syauth-mobile/src/vault.rs`,
`crates/syauth-mobile/src/mobile.udl`.
Boundary audit: `specs/audits/FFI-2026-10-22-vault-session.md`.
BLE framing: `crates/syauth-core/src/vault_ble.rs`,
`crates/syauth-mobile/src/vault_ble.rs`, `crates/syauth-core/tests/vault_ble.rs`.
Hardware, IPC, BLE adapter and Bitwarden integration remain S-022 work, not shipped.

## Traceability

Daemon registration wiring: `crates/syauth-presenced/src/vault_runtime.rs`,
`runtime.rs`, `main.rs`, `vault_service.rs`, and
`crates/syauth-transport/src/{peripheral,vault_registration}.rs`.
The startup flags require protected metadata, matching active phone identity and
the approved runtime credential. Radio registration is replaced under a lifecycle
lock; the local service follows the current enrolled endpoint. Normal shutdown
drains the listener, abrupt runtime drop revokes and aborts it. Tests cover these
ownership contracts, real socket/TLS endpoint replacement and missing endpoints.
Threat review: `specs/threat/THREAT-2026-10-23-vault-runtime.md`.
This is source wiring, not a deployment or a completed phone enrollment flow.
Verification: 569 workspace tests pass, with nine gated skips. Clippy and
formatting pass. The lint dependency gate still fails the same three documented
maintenance advisories; no suppressions were added.

Registration retirement: `VaultGatt::retire()` in
`crates/syauth-transport/src/vault_gatt.rs`. Radio-boundary regression tests cover
active transaction invalidation, delayed reactivation and late packet rejection.
These tests do not verify live daemon replacement/removal wiring.
The full workspace suite passes 557 tests with nine gated skips. Clippy and
formatting pass; `make lint` still fails the three documented maintenance
advisories. Threat review: `specs/threat/THREAT-2026-10-23-vault-retirement.md`.

Threat model: `specs/threat/THREAT-2026-10-22-vault.md`.
No runtime completion claimed by this document.

## Verification checkpoint — October 22, 2026

- 23 hybrid-policy/channel tests and 12 canonical-record tests pass at the
  hardware round-trip checkpoint; focused core Clippy passes.
- Clippy with warnings denied and formatting checks pass. `make lint` remains
  blocked by three unmaintained-dependency advisories; see `docs/security.md`.
- Android ARM64 native cross-build and debug/test APK builds succeed.
- `VaultKeyStore.kt` creates a hardware-verified StrongBox AES key with per-use
  authentication. `VaultHardwareCapabilityTest.kt` proves nonexportability and
  unauthenticated-use denial on Pixel 7a, Android API 36. No real vault secrets.
- The opt-in `VaultBiometricRoundTripTest` passed on the real phone with four
  user fingerprint approvals: synthetic encryption, successful decryption,
  rejection of altered binding data, and rejection of altered ciphertext.
  The disposable hardware key is deleted in test cleanup. Four hardware
  capability tests also pass. No Bitwarden secrets were used.
- Canonical request records bind UID, account, host and enrollment. The shared
  channel enforces one incoming/outgoing record and closes on receive/send
  errors. Transport resource limits and production adapters remain unverified.
- Enrollment provisioning, BLE stream adapter,
  verifier IPC, Bitwarden changes, restart and recovery tests are still open.

## Native session checkpoint — October 22, 2026

- Thirty TLS/channel tests, twelve canonical-record tests and six mobile session
  tests pass. The full workspace run passes 473 tests, with nine gated skips.
- The channel rejects empty input and TLS close-notify, enforces 16 KiB chunks
  and 64 KiB cumulative traffic per direction, and verifies negotiated hybrid
  group, cipher and TLS version in addition to peer identity and ALPN.
- UniFFI exports a mutex-owned single-use session with explicit cancellation.
  It binds the response to its pending request and rejects late/repeated results.
  Kotlin arrays are caller-owned; wiping the native buffer is not a guarantee
  that every JVM/TLS copy is erased.
- Four native Android ABIs and matching Kotlin bindings build. Android APKs and
  JVM tests pass. Installed APKs preserve existing app data and pairing.
- Pixel 7a/API 36: `VaultSessionInteropTest` passes an actual hybrid handshake
  and bound response against the synthetic Rust loopback peer through an ADB
  Unix-socket bridge. Five `NativeBindingSmokeTest` cases pass. The test bridge
  was removed afterward; no Internet permission was added to the application.
- This transport test used disposable identities and synthetic data, not BLE,
  a real enrollment, or a Bitwarden secret. It does not close the runtime gates.
- Clippy and formatting pass. `make lint` still fails on the same three
  maintenance advisories, without new suppressions.

## BLE framing checkpoint — October 22, 2026

- Full workspace: 486 passed, nine ignored. Clippy and formatting pass;
  `make lint` still fails only the three known maintenance advisories.
- The packet contract is pinned in `docs/vault-channel.md`, including separate
  characteristic UUIDs, OPEN/DATA/CANCEL, negotiated size limits and sequences.
- Ten packet-level tests pass natively and under Miri, including malformed
  fields, token substitution, replay, budgets and cancellation. A separate
  injected-expiry unit test verifies rejection after the fixed deadline.
- Eight mobile-session tests pass, including an actual mutually authenticated
  TLS request/response carried through the new minimum-size packet stream.
- Android native libraries for all four ABIs, generated Kotlin, APKs and JVM
  tests build. Pixel 7a passes the updated BLE-framed native interop test and
  five smoke tests, using synthetic material through ADB, not a real BLE link.
- No production radio or root verifier configuration was changed. Registering
  the new characteristics, serialized GATT delivery, enrollment provisioning,
  system IPC and Bitwarden restart/Firefox/recovery verification remain open.

## Android GATT checkpoint — October 22, 2026

- `bg/GattOperationQueue.kt`, `bg/GattOperations.kt` and `bg/VaultGattListener.kt`
  integrate with the existing `bg/PersistentGattClient.kt`; no second runtime
  Bluetooth connection is introduced.
- The bounded queue serializes PAM and vault operations, rejects stale timers,
  closes on callback/start failure and resumes only after a connection reset.
- Vault readiness requires MTU negotiation and CCCD acknowledgement. Tests prove
  pre-readiness/stale/disconnected notifications are ignored, payloads are copied,
  writes are acknowledged serially, unsupported MTU is rejected and a reused
  GATT handle renegotiates correctly after reconnect.
- All 124 Android JVM tests pass; debug app and instrumentation APK builds pass.
  `make lint` still fails the three known maintenance advisories after Clippy
  and formatting pass. No new suppressions were added.
- This checkpoint is source/build verified, not installed or radio verified.
  Enrolled-coordinator wiring and desktop GATT registration remain open. Do not
  treat mock-radio tests as evidence of persistent Bitwarden unlock.

## Desktop ingress checkpoint — October 22, 2026

- `crates/syauth-transport/src/vault_gatt.rs` constructs the independent vault
  characteristics, validates write metadata, bounds incoming packets and peer
  checks, and rejects unavailable/busy admission.
- Regression tests reproduce rejection of a packet when its peer check completes
  after connection invalidation, queue exhaustion and owner destruction.
- Seven focused ingress/admission tests and the full `make test` suite pass.
  Workspace Clippy and formatting pass; `make lint` still fails the three
  documented maintenance advisories without new suppressions.
- This is not yet a usable desktop transaction adapter: epoch-bound send/receive,
  deadline enforcement and daemon registration remain open, followed by actual
  enrollment, hardware consent, IPC and Bitwarden restart/recovery verification.

## Desktop transaction checkpoint — October 22, 2026

- `VaultTransaction` binds send/receive to its admitted connection generation and
  a nonrenewable 60-second deadline. It serializes operations through an exclusive
  reservation and exposes the negotiated packet size for shared BLE framing.
- Radio-boundary tests cover packet delivery, replacement/disconnect rejection,
  deadline expiry, stalled writes, cancellation of pending reads/writes, terminal
  errors and reservation release. These tests use synthetic packets, not secrets.
- Verification: all 15 focused adapter tests pass; `make test` passes 501 tests
  with nine gated skips. Workspace Clippy and formatting pass. `make lint` still
  fails the same three maintenance advisories, with no added suppressions.
- The adapter is not registered in the running daemon. TLS exchange orchestration,
  enrollment, phone approval coordination, root IPC and Bitwarden integration
  remain open; this checkpoint does not prove live BLE or persistent vault unlock.

## Desktop encrypted exchange checkpoint — October 22, 2026

- `crates/syauth-transport/src/vault_gatt/exchange.rs` connects the admitted
  transaction to shared hybrid TLS, BLE framing and canonical response binding.
  A fresh server session and random routing token are created for each exchange.
- `vault_gatt/tests/exchange.rs` tests real cryptography over a simulated radio:
  wrap/unwrap success, wrong account or request, phone denial, replayed response
  fragments, malformed TLS input and refusal to start from a response record.
- Request and response buffers are owned and wiped on drop; no request is sent
  before channel authentication, and errors never return a response payload.
- Verification: `make test` passed 508 tests with nine skips. After adding the
  response-kind admission test, all eight focused exchange tests passed. Final
  workspace Clippy/formatting passed; the lint gate still fails only the three
  documented maintenance advisories. No dependency versions changed.
- Root enrollment and caller authorization must supply the pinned configuration
  and canonical request. Daemon registration, phone coordinator, IPC, Bitwarden
  changes and restart/Firefox/recovery verification are still open.

## Local authorization and codec checkpoint — October 22, 2026

- `crates/syauth-presenced/src/vault_authorization.rs` derives caller identity
  from kernel socket credentials and constructs fresh, trusted-bound canonical
  requests. The root-owned metadata loader is a separate, still-open requirement.
- `vault_ipc.rs` defines bounded request/response encoding with wiping payload
  owners, no Debug logging and no secret-bearing failure responses. Its wire
  contract is pinned in `docs/vault-channel.md` for the native client adapter.
- Real socket-pair tests cover UID/account rejection, request rebinding,
  fresh IDs, a fixed read deadline, malformed/truncated payloads, operation-specific
  sizes and success/failure response roundtrips.
- All 15 focused tests pass. Full workspace tests and final Clippy/formatting
  pass; the lint gate still fails only the three documented maintenance advisories.
- The running daemon and PAM socket were not changed. Listener registration,
  enrollment provisioning, cancellation propagation, transport wiring and
  Bitwarden native integration remain open.

## Enrollment loader checkpoint — October 22, 2026

- `crates/syauth-presenced/src/vault_enrollment.rs` loads bounded, strict public
  metadata only through a root-owned, non-writable directory chain and a private
  regular file. Tests reject symlinks, hardlinks, unsafe permissions, wrong owner,
  FIFO blocking, oversized data, missing identities and unknown/duplicate fields.
- The loader does not prove enrollment consent. `prepare_tls` requires an existing
  secret-backend key matching the host certificate; no private-key file fallback
  or automatic identity regeneration was added. Synthetic storage fixtures and
  actual certificate/key validation test missing, invalid and mismatched keys.
- Shared TLS builders now guard owned DER bytes with Zeroizing before early
  configuration failures. The provider receives a separately wiped clone; this
  is an ownership-path review, not a claim that tests inspect freed secret memory.
- Verification: eight focused enrollment tests and 31 TLS/channel tests pass;
  full workspace tests pass 533 cases with nine gated skips. Clippy/formatting
  pass; `make lint` still fails the three known maintenance advisories. All four
  Android native ABIs, debug/test APKs and JVM tests build/pass. No APK was installed
  and no live phone or vault operation was performed for this checkpoint.
- Provisioning, durable secret-backend initialization, service registration,
  phone coordinator and Bitwarden/restart/recovery verification remain open.

## Request cancellation checkpoint — October 23, 2026

- `VaultService` owns one Unix socket, authorizes its kernel UID/account and
  forwards a fresh canonical request through the actual hybrid TLS exchange.
  It bounds response writes and never logs sensitive request/response contents.
- Extra local bytes or write-half closure cancel the pending request without
  returning payload. Cancellation wins a ready-response race. Cleanup attempts
  a routing-only CANCEL for at most 250 ms within the original deadline; radio
  delivery remains best effort, with the phone deadline as fallback.
- Real socket integration tests exercise authenticated success and both local
  cancellation paths. The radio fixture is feature-gated and has no runtime
  selection path. Unauthorized UID tests produce denial without radio traffic.
- These tests do not prove live Bluetooth, hardware approval, listener deployment
  or Bitwarden restart behavior. Those S-022 acceptance gates remain open.
- Verification: 541 workspace tests pass with nine gated skips, including the
  updated ctutils 0.4.4 and Tokio 1.53.3 dependencies. Clippy and formatting pass.
  The two new security advisories are cleared; the three documented zbus 5
  maintenance advisories still fail the lint gate. No updated binary was deployed.

## Listener lifecycle checkpoint — October 23, 2026

- `VaultService` now owns a bounded listener loop with at most eight handlers.
  An idle caller does not block another request; excess connections close.
  Revocation cancels incomplete reads, reservations and phone exchanges, wins
  the tested authenticated-response race and disables the instance permanently.
- `VaultSocket` validates root-owned ancestors, requires root, sets mode 0600
  and the enrolled UID, refuses existing entries and cleans up by device/inode.
  Filesystem tests use private temporary paths; deployment ownership is unproven.
- [Lifecycle threat review](../threat/THREAT-2026-10-23-vault-lifecycle.md) keeps
  V4/V5 open. The current daemon is unchanged. Persistent enrollment removal,
  runtime registration, boot-storage setup and device/client verification remain.
- Verification: all 554 workspace tests pass with nine gated skips; Clippy and
  formatting pass. The dependency gate still fails the three existing zbus 5
  maintenance advisories. No service, socket, enrollment or APK was installed.

## Approved boot identity restoration — October 23, 2026

DEV-006 records explicit approval for an encrypted systemd boot credential.
Implementation target: `vault_enrollment.rs` restores a validated TLS identity
from a protected systemd runtime credential into the existing kernel keyring.
No phone hardware key or plaintext vault key enters this credential.

Acceptance tests must cover a matching key, malformed/mismatched identity,
missing and oversized credential, wrong owner, unsafe permissions, symlink,
hardlink, FIFO, storage failure and repeated restoration. A rejected credential
must not replace an existing key. Existing file-boundary tests remain required.
Boot wiring, encryption provisioning, restart and live BLE verification remain
separate acceptance gates; loader tests alone cannot close S-022.

Implemented the root-only loader and validated restoration seam. The existing
eight enrollment tests now also cover valid/repeated restoration, invalid and
certificate-mismatched keys, conflicting stored identities, backend read/write
failure and rejection through the public credential entry point. The file reader
uses a preallocated wiping buffer to avoid leaving secret bytes in old growth
allocations. Workspace verification passes 554 tests with nine gated skips;
these tests do not exercise systemd decryption or a real boot into the keyring.
Clippy and formatting pass. `make lint` still fails only the three documented
maintenance advisories (RUSTSEC-2026-0370/0371/0372), with no new ignore rules.
Implementation commit: `73dbea4`. No deployed service or phone app was changed.

## Android coordinator source work — October 23, 2026

### Android runtime attachment

`VaultRuntime.kt` connects persisted public enrollment, confirmed phone identity,
the approved TLS storage and the existing fingerprint UI. `PersistentManagedClient`
owns coordinator lifetime; both startup factories (activity and resurrected
service) use the runtime. No metadata means no vault coordinator; no TLS key means
session failure, not automatic replacement. `VaultCoordinator` now rechecks current
enrollment before receiving, prompting and responding.

`VaultRuntimeTest` exercises missing/corrupt metadata, peer mismatch, phone identity
replacement and bond removal using actual temporary files. `VaultManagedClientTest`
checks repeated starts, stop closure and restart creation. The real native-TLS
fixture includes revocation while approval is pending and asserts no response is
queued afterward. These are host tests, not deployed runtime or BLE acceptance.
No keys/enrollment were provisioned on the actual phone by this source change.

### Approved separate TLS identity storage

#### Pixel verification of DEV-007

Built and installed app/test APKs from source `6c8250c` with `adb install -r`,
preserving app data and the existing bond. Device: Pixel 7a, Android API 36.

- App APK SHA-256: `301dbb335883e4f5a4fd0516a9390deebaf48ea730773792a6f8e474cab88647`.
- Test APK SHA-256: `cd21e1f64d572c64aca24de339319f285e1f02e69ee694976fc836f26f19d1c9`.
- `VaultTlsStorageTest`: OK (1 test), actual StrongBox encrypted persistence,
  reopen, key-policy assertions, tampering/wrong-AAD denial and buffer cleanup.
- `VaultBiometricRoundTripTest`: OK (1 test), four fresh fingerprints authorized
  by the user's reply to `call_96c1603ce8fb42058e6b13d6e32676d1`; valid encryption
  and decryption succeeded, altered binding and ciphertext were rejected.
- `VaultHardwareCapabilityTest`: OK (4 tests), including rejection of vault-key
  use without biometrics. No real vault material was read or changed.

ADB went offline after the last test. Attempts to reopen MainActivity and return
to HOME failed with `device offline`; background-service restoration is therefore
not confirmed. The user was asked to open syauth manually. These tests do not
close enrollment, live BLE, desktop restart/reboot, Firefox or recovery gates.

User approved non-biometric StrongBox wrapping of the phone TLS identity in
`call_7c875befc1424ef89a99d56e1164649c`; DEV-007 records the precise boundary.
`VaultTlsStorage.kt` implements bounded encrypted file persistence, no overwrite,
alias/enrollment authentication, StrongBox policy checks and transient-buffer
wiping. `VaultTlsStorageValidationTest` checks rejected inputs and invalid files.
`VaultTlsStorageTest` is a device test using only disposable synthetic bytes: it
checks key policy, reopened storage, tampering, wrong enrollment, no overwrite and
wiping after a failed consumer. The subsequent Pixel run above verifies those
hardware assertions. Service attachment and enrollment provisioning remain required.

### Public enrollment record and storage

`VaultEnrollment.kt` validates bounded public identities, labels and canonical
binding, copies caller-owned arrays and strictly round-trips its versioned local
encoding. `VaultEnrollmentStore.kt` persists only public metadata using AtomicFile,
rejects replacement and checks the current bond on both save and load. No private
key backend is introduced. Tests cover truncation at every byte, oversized input,
trailing data, mutable caller buffers, mismatched bonds, corrupted storage and
reopening the stored file. Native TLS tests now use a decoded enrollment and check
private-key buffer wiping after both valid and invalid constructor calls.

Production storage callers must use `noBackupFilesDir` and obtain explicit
enrollment confirmation; the store alone is not proof of consent. Service
attachment, key custody provisioning and live enrollment remain open. The separate
question about non-biometric StrongBox wrapping of the phone TLS identity was
subsequently approved as DEV-007; this public metadata store itself holds no key.

Added `VaultBinding`, `VaultCoordinator`, `VaultApproval`, `VaultApprovalRegistry`,
`VaultApprovalActivity` and `VaultApprovalUi` under the Android `vault` package.
Host tests exercise real native TLS acceptance, binding mismatch rejection and
disconnect cancellation; registry/UI tests cover one-use tokens, missing requests,
unavailable hardware and notification cleanup. The activity invokes the existing
StrongBox CryptoObject operation and removes its separate task after completion.
The test-only JNA jar enables host native dispatch without changing Android's AAR.
The Rust loopback fixture accepts port zero for isolated concurrent test execution.

`make -f tests/vault-host.mk android-vault-host-test` reproduces these checks. They do not prove hardware
UI behavior or live Bluetooth. ADB is currently disconnected; no updated APK has
been installed for this source work. Persisted enrollment/service attachment and
all deployment/restart/recovery acceptance gates remain open.

## Updated Pixel deployment and synthetic verification — October 23, 2026

Built all four native Android ABIs and regenerated Kotlin bindings from source
at `d27d1ff`, then built the debug app/test APKs and ran the Gradle unit-test
target successfully. Installed both APKs with `adb install -r` on the paired
Pixel 7a; no uninstall or data clear was performed.

- APK SHA-256: `4589bd4d1307e53d1f0ad7a4257ffd406eb10b1abd886231caa3c1599abe55d4`.
- AAR SHA-256: `30da315c6b0ab6c918bf3def6c7d462c9dbb3ec0c3b816b39216f200bc1bf690`.
- Four hardware capability tests passed on the updated app.
- The user explicitly approved four prompts labelled "syauth security test".
  The biometric roundtrip test passed: valid encryption/decryption succeeded;
  wrong associated data and modified ciphertext were rejected.
- Native BLE-framed hybrid TLS interop passed on Android and the Rust fixture.
  This used the ADB bridge, not Bluetooth radio. The bridge was removed afterward.

All payloads and hardware aliases were disposable test data; no Bitwarden vault
material was used. Instrumentation stopped the app's background process, so the
app was reopened after testing. Desktop daemon deployment, enrollment, Android
approval coordination, live BLE and restart/recovery acceptance remain open.
