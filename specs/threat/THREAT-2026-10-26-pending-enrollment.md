# S-022 pending desktop enrollment

## Scope and assets

`vault_pending` prepares an inactive root-only directory containing the canonical
public host offer, selected phone address and approved systemd-encrypted host TLS
identity. It publishes a readiness marker last. It does not grant enrollment
consent, change a service, save a vault key, or communicate with a phone.

Assets are the original host-selected binding, certificate and labels, the
encrypted transport identity, and an honest incomplete/ready distinction. Local
unprivileged callers and malformed disk contents are in scope. Root/kernel and
the existing trusted systemd encryption binary are outside this boundary; DEV-006
already records the root/offline host-secret extraction limitation.

The privileged caller must obtain the account digest and UID correctly, load the
current bond from trusted storage, resolve the correct BlueZ phone address, reject
an already active enrollment, and obtain subsequent two-sided consent. A supplied
`Bond` is checked for confirmed status and consistent identity, but the library
does not independently prove where its caller obtained that value.

`prepare-vault-enrollment` now supplies that privileged boundary: it uses bounded
root-owned bond bytes with the common schema parser, rejects ambiguous/unknown or
revoked identities, and checks BlueZ powered/paired status without changing either.
DBus work has a ten-second deadline. The administrator still chooses the account,
UID, actual active-metadata path and phone address; paired status is not proof
that a particular signing identity belongs to that address. Subsequent matching
offers, two-sided fingerprint comparison and pinned TLS remain mandatory. No
preparation success is authorization to skip them. The CLI's non-root no-write
test and root protected-bond test cover those local boundaries. A separate real
BlueZ command test with the paired Pixel and synthetic account binding succeeded;
it neither enrolled the phone nor activated the verifier. The full
confirmation/activation flow remains an S-022 obligation.

Response review now compares canonical original bytes with the protected pending
offer and verifies the current confirmed bond before any display. The CLI loads
both from protected bounded files rather than accepting an exported offer as its
authority. Real-command tests reject altered binding without stdout and preserve
pending state. Review does not parse/validate private key custody, install a peer,
or replace explicit human consent; activation must still verify certificate/key
consistency and the encrypted credential before publishing active state.

## STRIDE and abuse paths

| Boundary | Spoofing/tampering | Repudiation/disclosure | DoS/elevation |
|---|---|---|---|
| Request | Confirmed bond identity, shared canonical encoder | Labels remain public metadata; no consent inferred | Root-only; invalid fields fail |
| Identity | OS randomness and local Ed25519 generation | Private key handed directly to approved encryption helper | No plaintext file/backend fallback |
| Directory | Root-owned non-writable ancestors, exclusive creation | 0700 directory, 0600 files; no contents in errors | Existing state preserved; partial state inactive |
| Reload | No symlinks/hardlinks, private root files, bounded JSON and offer | No Debug implementation or private-key output | Version/schema/marker rejection |
| Activation | Not implemented by this API | No claim of enrollment or biometric success | No runtime service consumes pending files |

## Confirmed publication boundary

`publish_confirmed` binds the caller's explicit comparison decision to the full
response digest, repeats original-offer/bond review and encrypted identity
validation, then exclusively creates a root-only confirmed directory. It writes
and synchronizes `syauth-vault-host.cred` first, synchronizes the directory, writes
and synchronizes `enrollment.json` last, and synchronizes the directory and parent.
Existing destinations, including dangling symlinks and incomplete directories,
are rejected without replacement. A failed write leaves state for explicit
inspection; no service must reference it after a failed command. A complete
metadata file alone is not evidence that the command returned successfully or
that the phone committed. Service deployment remains a separate operation.

The `confirm-vault-enrollment` entry point requires terminal input and output;
there is no acceptance flag. It validates before displaying the public record,
requires `CONFIRM` plus the entire fingerprint on a bounded input line, then
reloads protected pending state and the current bond after the human wait.
This defends against stale review after revocation. A root caller can still
synthesize terminal input or invoke the library: this is an explicit workflow
boundary, not a defense against root. The comparison phrase contains no secret.
The caller must actually compare both displays and confirm on the phone; receipt
of a public response alone is not phone consent or a successful enrollment.

Tests cover wrong/absent input, piped CLI acceptance, current-bond revocation at
prompt flush, successful synthetic publication, wrong comparison digest,
destination symlinks, existing destinations and private file/directory modes.
The root CLI test also invokes the real binary through an actual pseudoterminal
with synthetic confirmation input and checks that its published metadata loads.
The accepted root/OS durability limitations above are unchanged. Actual
interactive two-sided enrollment and boot acceptance remain open S-022 work.

Relay, replay, MitM and rogue bonding: this performs no radio or pairing action;
existing bonded identity is only a prerequisite, not consent to new TLS pins.
PAM misconfiguration and denial-of-unlock: no PAM changes or removal of recovery.
Phone theft: no key on the phone is created by this API, and no biometric gate is
removed. Root extraction remains the approved DEV-006 risk, not newly mitigated.
Presence tracking: no advertising changes; root-only labels are personal metadata.
Timing side channels: comparisons concern public metadata, not secret authenticators;
key handling remains in AWS-LC/systemd. The new directory permits denial of setup
after a failed preparation, intentionally requiring explicit recovery rather than
silently replacing identities.

## Tests and open integration obligations

`tests/vault_pending.rs` covers non-root rejection without side effects, actual
root/systemd preparation in disposable `/run` directories, reopen, duplicate
rejection, file modes, absent readiness, malformed/oversized bundle, revoked bond
and writable ancestry rejection. Concurrent root preparations also verify one
winner whose original offer survives reopening. The shared offer validator checks the independent
Android fixture, every truncation point and trailing bytes. Existing private-file
loader tests exercise its no-symlink/hardlink and ownership restrictions.

Stressors include concurrent callers, interruption before/after every fsync,
disk exhaustion, missing host encryption secret, revoked/changed bond, wrong
account/UID, swapped address roles, malicious paths, malformed bundle, credential
corruption and attempted overwrite. Fault injection below covers the five sync
boundaries in preparation and publication; physical power loss and full live
enrollment remain unverified. Owner: S-022. Durable
readiness means preparation finished, never that human confirmation happened.

Known residual risks: privileged caller correctness and root compromise, the
approved host-secret backend limitation, public-export metadata disclosure, and
filesystem/device durability outside successful fsync guarantees. No additional
risk acceptance or SPEC weakening is inferred from this implementation.

### Durable-boundary failure injection

The root-only `storage_failures_and_process_death_preserve_existing_state` test
uses actual filesystem operations with strace injecting EIO or SIGKILL at each
of the five fsync calls in preparation and publication (20 cases). It follows
the Rust test thread; traces are discarded and no data syscalls are logged.
All injected I/O failures return failure; killed processes are verified as
SIGKILL termination, not mistaken assertion failures. Created partial directories
remain present and retries refuse replacement. Before the readiness/metadata
write, reopening pending state fails or confirmed metadata is absent. The
protected source offer survives all publication attempts unchanged.

A failure after writing the final marker/metadata can leave parseable files;
that does not turn the failed command into successful publication or authorize
service activation. Operators must preserve and inspect such state, as documented.
This checks process death and reported filesystem errors, not physical power loss
or dishonest storage-device flush guarantees. Fixtures contain only disposable
TLS identities and synthetic account bindings, and are removed after the test.

## Service credential and socket-directory deployment

The optional `dist/syauth-vault.conf` drop-in retains the base unit's private PAM
runtime directory, adds a distinct vault runtime directory, selects a private
session keyring and loads only the approved encrypted TLS credential. It must not
be installed before confirmed enrollment. Systemd removes its runtime directories
on stop, preventing stale sockets from being carried across service restarts.

A live disposable-service test demonstrated that changing the vault directory
mode in `ExecStartPre` is insufficient: systemd reapplies `RuntimeDirectoryMode`
before the main process, and the main process observed 0700 rather than 0755.
The verifier now validates the dedicated directory's root-owned non-writable
ancestor chain, opens it without following a symlink, and changes its mode through
that directory descriptor during validated vault startup. It never creates or
changes the PAM directory. Socket mode remains 0600 and ownership is the enrolled
UID; IPC also retains its existing UID/account checks. Root compromise remains
out of scope, including root replacement of directories between checks.

The opt-in root test restores a disposable real TLS identity through actual
`LoadCredentialEncrypted` into two fresh `KeyringMode=private` services under
`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes` and `NoNewPrivileges`.
Each begins without the identity in its keyring, restores it through the real
loader, and builds the mandatory TLS policy from that keyring. It checks both
directory modes and the real socket's UID/mode; dropped-privilege probes confirm
the enrolled UID can write to the socket and UID 65534 cannot. The composed unit
template passes `systemd-analyze verify`. This does not prove the installed
daemon, BLE traffic, reboot, phone consent or a vault unlock. No live unit is
changed by this test; its temporary files and runtime directories are removed.
