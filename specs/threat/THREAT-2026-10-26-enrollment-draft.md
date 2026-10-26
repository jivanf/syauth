# S-022 pending phone enrollment identity

## Boundary, assets and actors

`VaultEnrollmentDraft` owns a fresh native TLS identity until an explicit commit
attempt or cancellation. Only its public record is exportable. The UI owner is
responsible for closing the draft on cancellation/destruction; process death
does not persist it. Input records, display comparisons and phone lifecycle are
trust boundaries. A radio attacker may replace public input, an accidental double
tap may repeat a callback, and a compromised app may invoke APIs without consent.
The pending software transport key is not the hardware biometric vault key.

## STRIDE

| Element | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| Draft | Caller must authenticate the comparison | Immutable copied record, full digest | API call is not consent | Native handle retained, public-only export | Failure consumes draft | No install before commit |
| Commit | Installer checks current bond | Exact fingerprint required | UI still required | Transfer array wiped in finally | No retry of consumed identity | Existing StrongBox policies unchanged |
| Lifecycle | No imported pending identity | Synchronized consumption | No persisted approval claim | Native owner closed | Cancellation intentionally aborts setup | No background auto-commit |

Stressors: cancellation, repeated cancellation, double commit, wrong comparison,
missing bond, changed bond, mutable export, recreated draft, process death and
partial installer failure. A matching fingerprint is not proof that a person
compared both trusted displays. The UI must not silently pass its own digest as
authorization. Existing installer preflights and final bond check still apply.

## Abuse paths and findings

Relay, replay, pairing MitM and rogue bonding are not mitigated merely by this
draft API; explicit two-sided confirmation and fresh per-unlock biometrics remain
required. PAM misconfiguration, phone theft, root extraction and radio denial
retain the enrollment-commit review's boundaries and DEV-006/007 limitations.
No radio advertisement is added (tracking unchanged). Fingerprints are public,
so comparison timing exposes no secret. Password recovery is unchanged.

DRAFT-01: high, S-022, documentation-only open finding: an unauthenticated UI
caller could pass the locally computed digest without human comparison. The
public API explicitly disclaims consent and no UI caller is supplied by this
step. Do not enable real enrollment until the authenticated confirmation flow is
implemented and verified.

Host tests use actual native identity generation: closed drafts reject export and
commit, mismatches/failing installs consume the draft without metadata writes,
public exports cannot mutate the record, and independent drafts have distinct
identities. A device test additionally commits a disposable draft once, reopens
its encrypted TLS identity and validates it through the native TLS constructor;
execution status belongs in the journey, not an inferred hardware claim.

No new residual-risk approval is inferred. Dropping an unclosed JVM object relies
on generated handle cleanup/OS process teardown; it is not a proven prompt
deadline or universal heap erasure. Crash persistence, confirmation UI and durable
recovery remain open. Failed installation can leave the previously documented
orphaned aliases/ciphertext; draft disposal does not delete established keys.
