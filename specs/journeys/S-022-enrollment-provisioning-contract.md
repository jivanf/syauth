# S-022 enrollment provisioning contract

This is the implementation contract for the missing enrollment command and phone
screen, not a claim that those entry points exist. It preserves the acceptance
gates in [JOURNEY-S-022](JOURNEY-S-022-persistent-vault.md).

## Existing boundaries

- `encode_host_offer` encodes public host-selected fields only.
- `encrypt_host_identity` consumes a generated Ed25519 TLS private key and returns
  the approved host-encrypted systemd credential. It does not save or install it.
- Android `VaultEnrollmentOffer.createDraft` checks the current bond before
  generating a phone identity. A draft exports public metadata, not its key.
- `PublicEnrollment.matches_host_offer` compares the returned record with the
  original offer. It is not proof of user consent.
- `EnrollmentMetadata.from_phone_record` needs the phone Bluetooth address
  separately: the record's `peer_id` is the desktop address, not the phone address.
- `PreparedVault.load` requires both metadata and a systemd runtime credential,
  and checks that the phone signing identity still belongs to a confirmed bond.

## Desktop preparation

Use an explicit root-operated command, not an automatic service startup action.
Require a selected existing, non-revoked bond. Take its signing public key as the
phone identity. The bond structure does not contain a Bluetooth address; resolve
and validate the selected BlueZ device independently, and retain that address in
the pending record. Never substitute the desktop address from a phone response.

Obtain the exact Bitwarden account identifier through the configured MCP server;
hash it for the account binding without printing it. The account display label is
not the identity. Record the intended local UID explicitly rather than taking the
root command's effective UID as the vault user.

Generate independent nonzero 32-byte host and enrollment identifiers with the OS
RNG, and generate the host TLS key locally. Use the enrollment identifier's hex
encoding beneath the `syauth.vault.` alias prefix. Encode the offer using the
shared encoder and encrypt the host TLS key using the existing credential helper.
Neither identity is reconstructed from a hostname, account label or Bluetooth
address. A new enrollment means new identifiers and a new TLS identity.

## Pending storage and failure behavior

Persist a versioned, bounded bundle containing the original public offer, selected
phone address and encrypted host credential in a newly created root-only pending
directory beneath root-owned, non-writable ancestors. No plaintext private-key
field is allowed. Use exclusive creation, mode 0700 for the directory and 0600
for its file. Reject existing pending or active destinations; do not merge them.

Write and synchronize the bundle before publishing a separate ready marker, then
synchronize the directory and its parent. A directory without a ready marker is
incomplete, not resumable as a confirmed enrollment. Retain incomplete state for
explicit inspection/recovery rather than silently deleting or replacing keys.
Pending state must never be a runtime service input. Concurrent preparation must
have one winner and leave the existing winner's bytes unchanged.

Export only the original public offer for phone transfer. Root must reread its
protected copy at confirmation; an exported copy supplied by the caller cannot
replace it. Public exports may contain account/host display labels, so treat them
as personal metadata even though they contain no private keys.

## Two-sided confirmation

The phone explicitly imports the public offer, creates one owned draft and exports
its completed public record. Both trusted displays show the full fingerprint of
that completed record, including both TLS certificates. The desktop first checks
the response against its protected original offer and current bond. Reject a
changed binding, alias, label, identity or host certificate before asking consent.

The user compares the displays and confirms on both sides. Do not equate a matching
fingerprint argument, successful parsing, or receipt of a file with confirmation.
The phone's existing one-use draft commits through the installer, with metadata
last. Desktop confirmation must validate the restored host key against its pinned
certificate before publishing active metadata. A failed or cancelled draft is not
silently regenerated; a new exchange needs a fresh explicit action.

## Activation and recovery

Only after confirmation may deployment reference the encrypted credential through
`LoadCredentialEncrypted` and the confirmed metadata through the verifier flags.
Keep the existing PAM socket permissions and password recovery unchanged. Verify
the vault socket's separate directory, UID authorization and service sandbox.
An incomplete phone/desktop commit must fail closed, without a plaintext or
non-biometric fallback and without overwriting either side's existing enrollment.

Test interruption at every durable boundary, duplicate preparation, symlinks,
wrong owner/mode, oversized/truncated bundles, swapped phone addresses, changed
bond, offer replacement, credential corruption and mismatched certificate/key.
These tests are required before offering enrollment on the real account.

Lost-phone recovery remains the master password plus required account factors,
followed by revocation and an explicit fresh enrollment. Never present copying the
encrypted host credential or storing it in Bitwarden as a backup of the phone's
non-exportable hardware vault key. Existing setup, phone replacement, custom app
deployment, Firefox integration and actual restart/reboot acceptance remain open.
