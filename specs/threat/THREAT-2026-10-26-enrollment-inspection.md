# S-022 public enrollment inspection

## Scope and boundary

The shared Rust reader and read-only CLI consume the existing Android SYVENR01
public record. Neither creates identities, persists enrollment, validates DER,
enables the daemon, or invokes a password-vault operation. The untrusted file is
an input boundary; the terminal is an output boundary. The kernel, terminal and
Android/Linux endpoints remain trusted. No BLE characteristics or pairing states
change in this step.

## Assets and actors

Assets are integrity of the full enrollment comparison, bounded local resources,
and the existing enrollment state. A local/radio attacker may supply a malformed
record, substituted certificates, misleading printable labels or a special file.
A compromised endpoint can replace its own display; the digest cannot defend
against that. Public account/host labels remain personal metadata, not secrets.

## STRIDE

| Element | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| Reader | Parsing does not authenticate | Full-record digest | No consent claimed | No private fields | 16 KiB bound, borrowed fields | No installation |
| CLI | Labels not authoritative | Hash original validated bytes | Explicit inspection-only output | Errors omit contents; no certificates printed | Nonblocking open, regular files only, bounded read | No root requirement or mutation |
| Existing BLE/bond/PAM/config | Unchanged | Unchanged | Unchanged | Unchanged | Unchanged | Unchanged |

## Stressors and abuse paths

Tests exercise truncation at every byte, trailing data, excessive length, length
overflow, zero identity, invalid UID, incorrect magic, lowercase/malformed address,
unsafe alias, blank/oversized/control-character labels, symlinks, FIFOs and
directories. A Node-generated fixture matches the Android and Rust fingerprints.

Relay: not mitigated by inspection; per-unlock gesture remains required. Replay:
not mitigated by inspection; fresh enrollment and confirmation remain required.
MitM and rogue bonding: not mitigated by parsing or receipt of a hash alongside
the record; compare full digests on independently trusted displays. PAM-stack
misconfiguration: unchanged, no stack edits. Phone theft: unchanged, hardware
biometric key remains mandatory. Root key extraction: DEV-006 limitation unchanged.
Denial of unlock: no runtime mutation; password recovery preserved. Presence
tracking: no new radio activity. Timing side channels: hashes and formatting use
public records only; no new secret comparison.

## Findings and tests

- INSPECT-01, high, S-022: assuming a parsed record or matching transported hash
  is consent permits attacker-chosen pins. Status: open, documentation-only at this
  read-only boundary. The explicit two-display confirmation/commit flow remains
  required; this command provides no installer path.
- INSPECT-02, medium: arbitrary file inspection can block or exhaust memory.
  Mitigated by regular-file checks, O_NONBLOCK/O_NOFOLLOW and bounded reads;
  `inspection_rejects_symlinks_fifos_directories_and_oversized_files` runs the real CLI.
- INSPECT-03, medium: terminal escapes or parser ambiguity can mislead comparison.
  Mitigated by canonical printable-ASCII fields and strict lengths, exercised by
  core malformed-record tests and the independent cross-platform digest vector.

No new residual-risk acceptance is requested or inferred. Endpoint compromise,
transport identity custody (DEV-006/007), and unfinished confirmation/recovery
remain as documented in the enrollment-commit review. A successful inspection
is not evidence of live enrollment, reboot persistence or Bitwarden unlock.

## Verifier schema conversion

The verifier can now map a parsed phone record to its public JSON schema. This
is a pure conversion, not a privileged install operation. It takes the phone's
Bluetooth address separately because the record carries the desktop's address.
The caller must obtain that phone address from the existing confirmed bond and
compare the binding and both certificate pins with the pending host exchange
before writing configuration. No confirmation finding is closed by this helper.
Tests use distinct account/host/enrollment values to catch swapped fields and
real generated certificates to verify that the mapped configuration still needs
its matching host private key from the secret backend. The verifier now rejects
the invalid UID sentinel, closing its format mismatch with Android/shared parsing.
