# S-022 host TLS credential preparation (DEV-006)

## Scope and assets

`vault_credential::encrypt_host_identity` consumes a bounded private Ed25519
PKCS#8 transport identity and returns a systemd-encrypted credential. It requires
root, validates the key with the existing AWS-LC signer, and invokes the installed
absolute-path `/usr/bin/systemd-creds` with a cleared environment. The operation
uses the previously approved host-key backend, not a TPM claim or a new backend.
It writes no plaintext or encrypted credential file and does not enable a service.

Assets: temporary transport key, systemd host secret, encrypted output and honest
failure reporting. Trust boundaries: caller to helper, helper to trusted systemd
binary, pipe input/output, and systemd's host-secret storage. Local users may call
the API or influence their environment; root/kernel/systemd compromise remains
outside this boundary. Only valid transport-key encoding is accepted; the caller
remains responsible for selecting the host TLS identity, never vault material.

## STRIDE

| Element | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| Caller/input | Root required | Ed25519 parse and 4096-byte bound | No consent implied | Wiping owner | Invalid input rejected | No UID override |
| Child process | Absolute trusted binary | Cleared environment, fixed backend/name | Opaque errors | Stdin only, stderr discarded, no raw stdout | Five-second exit deadline; child killed/reaped | No shell or caller arguments |
| Output | Systemd credential name | Authenticated credential format | No install claimed | Ciphertext only | 64 KiB output bound | No runtime configuration writes |

The bounded input fits a Linux pipe buffer; the PKCS#8 owner is dropped when the
operation returns. The signer is dropped before spawning. Output is read after successful
child exit; excessive child output can fill its pipe and cause deadline failure,
not unbounded memory growth. The guard kills/reaps an unfinished child on errors.
The trusted host-encryption executable is assumed not to leave descendants holding
its output pipe open. This is not a sandbox for an attacker-controlled executable.

## Stressors, tests and residual risks

Stressors: non-root caller, empty/oversized key, malformed PKCS#8, wrong key type,
missing executable, process failure, hung child, oversized output, wrong credential
name and endpoint compromise. Tests cover invalid bounds, non-root valid identity,
and an explicitly run root round trip through actual systemd encryption/decryption
using a disposable generated identity. Wrong-name decryption and malformed DER
are rejected. No secret input or decrypted result is printed by the tests.
The root integration test also changes a non-padding base64 character near the
encrypted credential's tail while preserving its textual encoding. Actual systemd
decryption rejects it and emits no plaintext. The unmodified credential remains
the positive control; this checks corruption rejection, not durable storage.
Timeout/process-failure branches are defensive handling, not claimed fault-injected
coverage. Standard workspace tests keep the root integration test opt-in.

Relay/replay/MitM/rogue pairing, PAM-stack semantics and phone theft are unchanged;
no biometric or enrollment authorization is performed here. Root extraction keeps
DEV-006's accepted limitation: the encrypted credential plus the host secret can
recover the transport identity. Denial of setup preserves existing password/PAM
paths. No radio activity/tracking changes. Cryptographic timing is delegated to
AWS-LC/systemd, not hand-written secret comparisons.

Pipe buffers, subprocess memory, OS paging and all crypto-provider allocations
are not claimed universally wiped. No new risk acceptance is inferred. Durable
root-only output storage, confirmed enrollment, boot restoration and recovery are
still required. A successful encryption test does not close those gates.

## In-memory enrollment validation

`decrypt_host_identity` uses the same root-only, fixed-name, cleared-environment
process boundary. Encrypted input is limited to 4096 bytes to fit the initial
pipe write; larger pending credentials fail closed even though the pending schema
allows 8192 bytes. Restored output is bounded to 4096 bytes, preallocated in a
`Zeroizing` owner to avoid reallocating plaintext, and never printed or persisted.
Non-success child exit discards output. The existing trusted-executable and OS
memory limitations above still apply; this does not add TPM protection.

`PendingEnrollment::validate_response_identity` first reuses original-offer and
current-bond review, then builds the mandatory TLS server configuration using the
restored key. It neither writes a keyring nor publishes active metadata. Root
tests use actual systemd credentials: the correct identity succeeds, a different
valid encrypted identity passes public review but fails certificate/key validation,
and malformed phone certificates fail. The credential test rejects corrupted and
malformed ciphertext. These tests address tampering/identity substitution; they
do not prove consent or successful phone enrollment. No new accepted risk or
change to the ten domain abuse paths above is introduced.
