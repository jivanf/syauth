# S-022 Android enrollment commit boundary

## Scope, assets and actors

The explicitly confirmed installer combines current bond checks, public metadata,
the per-use biometric StrongBox vault key and the separately approved encrypted
TLS identity. It does not implement the user's confirmation UI or authenticate an
untrusted enrollment offer. Its caller must complete those steps before invoking
`installConfirmed`. Keys and files are confined to the application's existing
Keystore namespaces and no-backup directory. The radio attacker, another desktop
user, phone thief and compromised endpoint retain their existing S-022 capabilities.

## STRIDE and failure cases

| Element | Spoofing/tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|
| Input | Exact current peer/phone identity; native TLS certificate/key validation | Explicit caller confirmation required | No raw-key persistence/logging; input wiped | Bounded key length | Validation is not consent |
| Hardware keys | StrongBox policy remains mandatory | Existing key policy checks | Separate TLS wrapping and biometric vault keys | Existing aliases rejected | No PIN/software fallback |
| Metadata | Commit last; no overwrite, including partial files | Public record identifies enrollment | Public data only | Fail closed on interrupted setup | Runtime rechecks current bond |

Ten stressors: missing bond, changed phone identity, malformed bond file, corrupt
certificate, mismatched private key, oversized input, existing metadata, interrupted
TLS file, hardware-key failure, process death during commit. Concurrent installers
are serialized within this process. Partial keys/ciphertext can remain after failure
and require explicit recovery; they do not activate an enrollment without metadata.
The installer does not silently remove a pre-existing key or record.

## Domain abuse paths and residual risks

Relay/replay/MitM/rogue bonding still require the authenticated channel and explicit
enrollment confirmation; this API alone mitigates none of those. PAM configuration
is unchanged. Phone theft does not bypass the per-operation hardware biometric gate.
Root extraction retains DEV-006's accepted limitation; a compromised phone process
retains DEV-007's transport-identity exposure. Denial of unlock retains password
recovery. This code advertises nothing, so presence tracking is unchanged. Existing
constant-time binding checks and vetted crypto remain in place for side channels.

Bond changes after a final check cannot be made atomic with Android Keystore and
file writes. Runtime revalidation rejects a removed/replaced bond. Crash recovery,
durable revocation and explicit confirmation UI remain open S-022 gates. A method
named `installConfirmed` must never be treated as proof that the user consented.

The public record now exposes its full SHA-256 confirmation fingerprint. This
binds all serialized fields, not just the TLS certificate, and introduces no key
storage or network path. It is not a signature: an attacker replacing a record
can also replace a digest delivered through the same channel. Only independent
trusted displays and explicit user comparison can authenticate the exchange.
No UI currently consumes this method, and MitM/rogue enrollment are not marked
mitigated by its existence. Tests pin an independently generated digest and reject
digest equality after every accepted single-byte mutation of the fixture.

## Test mapping

- Host: missing bond produces no public record and wipes its input.
- Host: base/backup/partial metadata prevents preflight without modifying files.
- Pixel instrumentation, isolated synthetic bond and disposable aliases: malformed
  TLS key rejected before key creation; existing TLS file preserved without creating
  a vault key; valid commit reloads; duplicate commit rejects and preserves metadata;
  decrypted stored TLS key remains accepted by the native session constructor.
- Live enrollment consent, reboot and recovery remain unverified, not closed by
  these isolated tests. The S-022 journey records actual execution results.
