# S-022 explicit phone enrollment UI

## Scope, assets and actors

The non-exported `VaultEnrollmentActivity` is reached from the paired home screen.
It imports a public host offer through the Android document picker, owns one
ephemeral `VaultEnrollmentDraft`, exports its public record through CreateDocument,
and requires a separate full-fingerprint comparison checkbox and confirmation
button before calling the existing installer. It has no private-key Intent,
saved-state, clipboard, log or export field. The native draft is closed on activity
destruction; recreation requires another import and comparison.

Assets: draft TLS private key, accurate public record/fingerprint, existing bond,
StrongBox vault and TLS-storage keys, and explicit human consent. Actors include
the legitimate user, an untrusted document provider, another installed app and a
physical phone holder. Android OS/app-process compromise is outside this boundary;
the existing DEV-007 TLS-storage limitation remains unchanged.

## STRIDE and canonical abuse paths

| Element | Spoofing/tampering | Repudiation/disclosure | DoS/elevation |
|---|---|---|---|
| Import | Strict offer parser and existing-bond match | Generic errors; no contents echoed | Fixed 16 KiB bound; no external activity launch |
| Draft | One owner, no replacement while pending | Private key remains native/in memory | Destruction closes; process death cannot resume it |
| Export | Exact public-record comparison before marking exported | Only public metadata, including personal labels | Export failure cannot establish first consent |
| Confirmation | Full fingerprint, separate affirmative checkbox/button | No claim that vault unlocked | Export and comparison required by session API |
| Commit | Existing bond recheck, no overwrite, native validation | Existing StrongBox encrypted TLS storage | Failure consumes draft; partial storage needs recovery |

Relay and replay: no unlock operation is introduced, and a completed export is
not an authorization response. MitM and rogue enrollment: importing alone does
not install keys; user comparison of both complete fingerprints remains required.
PAM configuration is unchanged. Phone theft is not addressed by assuming an
unlocked app is trusted: actual vault operations still require hardware biometrics;
setup is an explicit foreground action and existing enrollment cannot be overwritten.
Root extraction remains DEV-006's accepted desktop limitation. Denial-of-unlock
does not remove password recovery. Presence tracking gains no radio advertisement;
exported public labels are personal metadata. Secret cryptographic comparisons
and operations remain in the existing native/StrongBox implementations.

## Verification and limitations

`VaultEnrollmentSessionTest` exercises refusal without successful export or without
explicit comparison, mutated-export rejection, defensive public copies, repeated
close, and refusal after destruction. It uses actual native generated drafts and
never invokes a real vault operation. Document-reader tests pin the hard bound and
reject a stream returning zero progress. Existing installer/draft tests cover the
underlying storage gates; these are not substitutes for exercising the new screen.

Stressors: invalid offer, oversize input, provider failure/stall, export cancellation,
wrong bond, an existing enrollment, rotation/process death, repeated confirmation,
backgrounding during commit, native error, and partial StrongBox/file failure.
Provider IO runs off the UI thread; a hostile blocking provider can still delay
IO completion. Cancellation does not claim to interrupt every provider or hardware
call. An already explicitly confirmed commit may finish during activity teardown;
this is not revocation. No success is reported until the installer returns.

Actual Pixel import/export and protected desktop review were exercised with a
disposable account binding; full fingerprints matched, confirmation stayed disabled
without the comparison checkbox, and cancellation left no enrollment metadata.
No comparison checkbox or commit button was activated in this test. Interruption
and successful UI-driven installation remain S-022 acceptance obligations.
Other apps cannot directly start the activity,
but OS/root/app compromise and a user knowingly confirming mismatched displays
are not solved here. No additional biometric bypass or fallback is introduced.
