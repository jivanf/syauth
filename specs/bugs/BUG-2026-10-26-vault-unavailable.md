# Vault enrollment reports unavailable without a phone prompt

## Summary
Unchecking the restart-password setting in the installed private Bitwarden
desktop reports `phone unlock unavailable`; no phone approval is observed.

## Reproduction
- Method: user-operated desktop settings, respecting the Bitwarden MCP-only rule.
- Evidence: user screenshot reports `Error invoking remote method 'biometric':
  Error: phone unlock unavailable`.
- Root verifier active; enrolled phone bonded and connected; Android logs show
  successful service discovery and both notification descriptor writes.
- Observed verifier request sockets 12820998 and 12877764; both subsequently
  closed. No duplicate request was launched by the assistant.

## Expected Behavior
An authenticated channel reaches a fresh hardware-backed phone approval, then
returns only the wrapped key to the desktop for persistent ciphertext storage.

## Actual Behavior
Desktop reports unavailable, with no observed phone approval.

## Root Cause Analysis
The initial cause was not established. A later user retry produced `vault channel exchange failed
error=Timeout` at 17:42:24 Pacific on October 26. Its socket closed afterward.
This rules out failure to reserve that attempt's channel but does not establish
whether TLS completed. The existing response intentionally merges several failures.
The next observed attempt opened at 17:52:17 Pacific and ended at 17:53:17 with
`vault receive failed awaiting_approval=false` and `error=Timeout`; no TLS-ready
marker was emitted. Android forced a reconnect at 17:52:18, then rediscovered
services and subscribed. This locates the stall before TLS authentication, not
inside the biometric UI. A failed vault characteristic write now records only
its numeric Android GATT status before the existing recovery path runs.
Connectivity alone does not prove an authenticated TLS exchange. Distinguish
reservation failure from transport exchange failure before changing behavior.

Internal disposable-data probes reproduced Android GATT status 6 and the verifier
marker `vault write operation rejected prepare=false request=false` before TLS.
BlueZ 5.87 `src/gatt-database.c:append_options` omits the `type` option for local
WriteValue callbacks. bluer 0.17.4 defaults that absent field to `WriteOp::Command`.
Requiring `Request` therefore rejects normal Android WRITE_TYPE_DEFAULT traffic.
Source: https://github.com/bluez/bluez/blob/5.87/src/gatt-database.c#L2225-L2259

The regression test `bluez_missing_write_type_is_not_a_reliable_write` failed
with the previous predicate. The corrected predicate rejects explicit Reliable
metadata but tolerates the default. This field does not attest the actual ATT
opcode; the write-with-response characteristic and Android write mode remain
unchanged. Offset, prepare-authorization, size, MTU, bounded queues, peer/epoch,
mutual hybrid TLS, enrollment binding and fresh hardware biometrics remain gates.
No vault data is used in these probes. Live verification remains required.

The corrected verifier release was deployed with rollback at
`/usr/local/libexec/syauth-stage-rollback.8a56StPY/syauth-presenced.abadbc3`.
Full `make test`: 597 passed, 19 gated skips. Formatting/Clippy pass;
`make lint` still fails the three recorded maintenance advisories. The first
post-restart probe returned unavailable while Android was reconnecting; it
does not test the corrected write path. No successful unlock is claimed yet.

At 18:14:55 Pacific the next internal probe sent OPEN and at 18:14:57 logged
`vault TLS authenticated`; it returned status 1 (denied), zero payload bytes.
This verifies the write-metadata fix on the live link, but exposes a subsequent
phone approval failure. Android diagnostics in `909a884` log only a fixed stage
and exception class, never exception messages, stack traces or request contents.
The rebuilt APK passed its host tests and was installed without clearing data.
A reconnect after APK replacement returned reservation-unavailable despite
successful CCCD callbacks; the verifier was restarted with no active request.
Both approval completion and reconnect reliability remain acceptance gates.

The next sequential probe (18:19:57 Pacific) returned denial with
`Approval failed stage=cryptography type=IllegalBlockSizeException`. Production
called `Cipher.updateAAD` before the per-operation biometric authorization,
unlike the previously successful `VaultBiometricRoundTripTest`, which authorizes
before updating AAD. Android's Keystore CipherSpi caches AAD operation errors
and rethrows them from doFinal as IllegalBlockSizeException. The production
ordering now matches that tested hardware sequence: prepare, authorize the same
Cipher, update the unchanged binding, then doFinal. No key policy is weakened.
Live verification of this correction is pending; the stage diagnostic alone
does not prove the exception's underlying Keystore error code.

## Live correction verification

Verifier `456d78d` and Android `7ddd52e` completed the internal synthetic wrap
after the update: status 0, 60-byte ciphertext. The Android system hierarchy
showed `Approve vault access` and the enrolled labels. A subsequent sequential
roundtrip at 18:23 Pacific used random 32-byte disposable data, kept ciphertext
only in process memory, and obtained separate successful wrap (60 bytes) and
unwrap (32 bytes) responses over fresh authenticated BLE TLS sessions. A
constant-time comparison matched the recovered plaintext. All probe buffers
were wiped before exit. No real vault key or password was read or persisted.

Final Rust suite: 597 passed, 19 gated skips; Android host suite/build succeeded.
Formatting and Clippy pass; the recorded three maintenance advisories still fail
aggregate lint. Changes are committed; installed verifier/Android are updated.
This closes the reproduced synthetic write/approval failures, not S-022:
actual Bitwarden enrollment, app/OS/phone restart, Firefox, recovery and the
post-APK-replacement notification reconnection failure still need verification.
Configured Bitwarden MCP exposes no desktop biometric-setting/enrollment operation;
do not substitute a browser, CLI, desktop automation or direct vault-state access.

## Diagnostic Change
### Reconnect reproduction — 2026-10-27

After the successful desktop and Firefox requests, a controlled transport-only
disconnect reproduced the stale notification channel without another vault
operation. No authentication request was pending. Verifier PID 247205 remained
running throughout; enrollment and bond state were not changed.

- `bluetoothctl disconnect 24:95:2F:DB:64:96` completed successfully.
- Android recorded disconnection at 11:14:48 Pacific, its 15-second watchdog,
  then reconnection at 11:15:04 and service discovery at 11:15:05.
- Both Android CCCD writes reported status 0 at 11:15:05.
- A system-bus monitor restricted to `GattCharacteristic1.AcquireNotify`,
  started before disconnection, observed no replacement acquisition during
  reconnection.
- `ss -xnp` showed the same two verifier notification sockets, inodes 674853
  and 672868, with peer inode 0 after reconnection (previously 674852 and
  672867). Thus successful Android subscription callbacks did not restore
  the underlying desktop notification channels.

This identifies a subscription-lifecycle failure before TLS or biometric
approval. It does not yet establish why BlueZ omits reacquisition or prove a
fix. Next, test whether explicitly disabling then enabling the CCCD restores
acquisition, retaining all enrollment, TLS, biometric and deadline checks.

### Subscription renewal verification

The Android client now serializes acknowledged disable and enable CCCD writes
for each notification characteristic. Its vault readiness callback remains after
the enable acknowledgement, and a failed reset closes the operation queue.
The vault regression failed before the change, then passed; the existing
same-handle reconnect regression was strengthened for PAM and also failed before
the matching PAM change. The additional reset-failure test rejects vault writes.

With the updated APK installed in place (no data clearing), the same verifier
PID 247205 received fresh `AcquireNotify` calls for vault `char2`, where the
unchanged enabled-only subscription had received none. A controlled disconnect
produced another fresh vault acquisition without restarting the daemon. Applying
the same reset to PAM also restored `char0`: at 11:20:08 Pacific both callbacks
arrived and both verifier sockets had live peers. No vault payload or biometric
request was sent by these transport checks. Full unlock after reconnect remains
a separate acceptance check.

A second controlled disconnect with both resets installed initially encountered
two service-discovery disconnects (Android status 147). The existing watchdog
recovered without intervention: at 11:21:23 Pacific, all four CCCD writes
succeeded and BlueZ reacquired both `char0` and `char2`. Verifier PID 247205 was
unchanged, with new live socket pairs 1067656/1067655 and 1067658/1067657.
This verifies transport recovery after that disconnect, not a latency guarantee
or an end-to-end vault unlock.

Verification: 175 Android host tests passed, zero skipped/failed; APK build
succeeded. Rust suite: 597 passed, 19 gated skips. Formatting and Clippy pass;
aggregate lint still fails on RUSTSEC-2026-0370/0371/0372, without suppressions.
The retained bond, enrollment, TLS policy, per-operation biometric requirement,
queue bounds and deadlines are unchanged.

Add warning events at the existing reservation and unavailable-exchange branches.
Only the fieldless `VaultGattError` enum is formatted. No request, binding,
payload, account, certificate, key or packet is logged. Do not add data-bearing
fields to this diagnostic error without revisiting that guarantee. Response
mapping, consent, deadlines and credential handling remain unchanged. Timing of
failed attempts is observable to journal readers; payload logging is forbidden.
Additional static markers identify opening-send completion, TLS authentication,
and whether a failed receive occurred after the application request was queued.
The boolean is a protocol stage, not proof that Android displayed a prompt.

## Traceability
- Diagnostic source: `crates/syauth-presenced/src/vault_service.rs`.
- Existing tests: that module's unauthorized, cancellation, lifecycle and
  synthetic transport tests; full `make test` and `make lint` gates.
- Root-cause regression test and fix: pending diagnostic evidence.
- Journey: `specs/journeys/JOURNEY-S-022-persistent-vault.md` remains open.

## Diagnostic Verification
`make test` passed 596 tests with 19 gated skips. `make lint` passed its
formatting/Clippy checks but failed on the existing unmaintained-dependency
advisories RUSTSEC-2026-0370/0371/0372; no ignore was added. The release verifier
built and was deployed from `f218e1a` after the observed request closed. The
previous binary is retained under
`/usr/local/libexec/syauth-diagnostic-rollback.aiSVuR0N/`. Service startup restored
the vault listener and UID-1000 mode-0600 socket. This is diagnostic deployment,
not evidence that the reported unlock failure is fixed.

Stage diagnostics from `8126de6` were subsequently deployed after confirming no
request socket remained. The full test run passed 596 tests (19 gated skips);
the final transport rerun passed 76 (3 gated skips). Clippy and formatting pass;
the same three maintenance advisories still fail the aggregate lint gate.
Rollback binary: `/usr/local/libexec/syauth-stage-rollback.8a56StPY/`.
The listener restarted successfully; phone notification resubscription must be
verified before the next manual vault request. No root cause or successful
enrollment is claimed by this diagnostic-only change.

Android numeric-write-status diagnostics from `011e395` passed all 173 host
tests with `SYAUTH_NATIVE_TEST_ROOT` enabled (zero failures/skips). The APK was
installed with `adb install -r`, retaining the existing enrollment, and the new
process successfully completed both notification subscriptions. APK SHA-256:
`5cf1f9168d8fdb19d9271cda8ed2356f2c1a7c7ad67c452852b6dd24753b975b`.
The aggregate Rust lint gate remains failed only on the same three maintenance
advisories. A fresh user-operated retry is required for the numeric status.
