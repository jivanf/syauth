# S-022 public host-offer import boundary

## Scope, assets and actors

The Android SYVOFR01 parser and offer-to-draft operation accept an untrusted public
file. Parsing is independent of Android storage and native identity generation.
The explicit draft operation checks the current bond and absence of an existing
enrollment before generating a memory-only TLS identity. This is not the file
picker UI, host provisioning, BLE transport or an enrollment commit.

Assets: current bond/enrollment integrity, bounded memory, local TLS identity
custody and honest prompt labels. Attackers may supply arbitrary bytes, replay
an offer, replace labels/pins, or change a bond while setup is underway. An
endpoint compromise remains outside the protection of a comparison digest.

## STRIDE

| Element | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| Parser | Parsing is not trust | Fixed schema, canonical ASCII, bounds | No consent recorded | Public data only | 16 KiB/field bounds | No side effects |
| Draft start | Exact current phone identity/address | Copies input, preflight metadata | Caller must explicitly request | No private key imported/exported | Existing metadata blocks setup | No installer call |
| Confirmation | Still required on both devices | Final full-record digest | UI unfinished | No vault data | User may cancel | No implicit approval |

Stressors tested: every truncation offset, oversized total size, trailing bytes,
wrong magic, oversized declared field, zero identities, malformed address/alias,
blank/oversized/control-character labels, missing/changed bond, existing metadata
and caller mutation. Native success testing uses a synthetic bond and a genuine
generated host TLS certificate; it asserts no metadata was written.

## Domain abuse paths and findings

Relay/replay/MitM/rogue enrollment remain unresolved by an offer alone. Both sides
must compare the completed record against the original pending host state and
explicitly confirm its full fingerprint; replayed offers cannot authorize unlock.
PAM configuration is untouched. Phone theft still requires per-use biometrics;
root extraction retains DEV-006's limitation. A malformed offer can deny its own
setup but does not remove password recovery. No new advertisement or tracking
identifier is emitted. All parser comparisons concern public values, not secrets.

OFFER-01, high, S-022, documentation-only open: a caller treating an imported offer
as trusted can enroll attacker-chosen pins. No UI/host commit is provided here;
the final two-sided pending-state verification remains mandatory. Certificate DER
validity/key compatibility is enforced by the native installer, not this parser.
OFFER-02, medium: malformed-file resource and label attacks are mitigated by the
bounded fixed parser and validation tests. A Node-encoded fixture pins its bytes.

No new residual risk is accepted. Bond races are rechecked by the installer and
runtime; the offer check alone is not atomic with later setup. Keystore policy,
private-key storage and biometric authorization are unchanged. Successful tests
of this API do not prove a user completed enrollment or restart-persistent unlock.
