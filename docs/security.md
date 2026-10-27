# Security model

Host TLS credential preparation uses the explicitly approved systemd host-key
backend, with the private identity passed through stdin and no plaintext file.
It does not provide TPM protection or resist root/offline extraction of the host
secret. See [the preparation review](../specs/threat/THREAT-2026-10-26-host-credential-preparation.md).

A public host enrollment offer is untrusted input, not an approval. Android checks
its bounds and current bond before creating a memory-only draft, but the complete
record still requires independent two-sided confirmation against the pending host
state. See [the offer import review](../specs/threat/THREAT-2026-10-26-enrollment-offer.md).

Public vault-enrollment inspection is read-only and is not authorization. Compare
the complete record fingerprint on independently trusted phone and desktop
displays; an attacker can replace both a record and a digest sent alongside it.
See [the inspection threat review](../specs/threat/THREAT-2026-10-26-enrollment-inspection.md)
and [the current setup status](vault-channel.md). The confirmation/commit workflow
and restart/recovery acceptance gates remain open.

Pending phone enrollment identities are memory-only and single-use. Cancelling
or attempting a commit disposes of the draft; a failed attempt cannot be retried
with that identity. This does not authenticate the UI caller or erase partial
installer state. See [the draft ownership review](../specs/threat/THREAT-2026-10-26-enrollment-draft.md).

The hardened deployment uses a root-owned `syauth-presenced` system service. PAM connects through `/run/syauth/auth.sock`; the directory is root-only, the socket is mode 0600, and the daemon rejects non-root peer credentials before parsing a request. A successful PAM verdict requires a consistent Boolean result, `reason="ok"`, and a correctly sized proof from the daemon.

Each phone response is gated by Android strong biometric authentication. Pairing requires an explicit command and LE Secure Connections confirmation. Rotating BLE identifiers reduce passive tracking.

This protects against ordinary same-user malware replacing the verifier, malformed local responses, recorded-response replay, and opportunistic pairing downgrade. It does not protect against root or kernel compromise, Android TEE compromise, BLE radio jamming, or a sophisticated relay combined with a user approving an unexpected prompt.

Keep password authentication as the recovery path. Treat unexpected phone prompts as hostile. Revoke and re-pair after suspected root compromise or phone loss. The current root-owned disk key files are a target-host compromise risk; a keyring-backed migration remains a release-hardening item.

## Persistent vault unlock (S-022, acceptance incomplete)

The hybrid TLS, Android StrongBox approval, BLE channel and custom Bitwarden
client are wired and installed on the original computer. Real desktop-process
restart unlock and Firefox lock/biometric unlock passed on October 27. Full
computer/phone/browser restart, updated unlock-after-reconnect and replacement
recovery acceptance remain incomplete. See
[`vault-channel.md`](vault-channel.md). Never send vault material in existing PAM
frames or use the public-input `bond_key_from_pubkeys` output as an encryption
secret. Do not persist an unprotected vault key through Bitwarden's upstream
Linux Secret Service option as a substitute.

Synthetic tests now exercise hybrid TLS, bounded BLE framing, Unix-socket
authorization and cancellation. Earlier Pixel 7a tests exercised StrongBox
biometric encryption/decryption with disposable test data. Neither those tests
nor the simulated-radio service tests prove live persistent Bitwarden unlock;
enrollment, deployment, restart and recovery gates remain open. See the S-022
journey for checkpoint-specific evidence.

DEV-006 explicitly authorizes an encrypted systemd boot credential for the
desktop TLS identity, restored into the root service's private kernel keyring.
This is not hardware-backed storage on the current desktop: root, or an attacker
with both the encrypted credential and systemd host encryption key, can recover
the TLS identity. The phone's hardware vault key remains non-exportable and
fresh biometric authorization remains required. The credential loader validates
the enrolled certificate before storage, rejects conflicting existing identities,
and wipes its file buffer. It does not yet establish deployed boot persistence.

UniFFI was upgraded to the approved exact 0.32.2 runtime/generator pair, and the
vendored Askama patch removes basic-toml (see the FFI upgrade audit). The three
Secret Service/zbus 5 maintenance advisories remain unresolved, without ignores.
The October 23 audit additionally identified RUSTSEC-2026-0385 (ctutils mask
generation) and RUSTSEC-2026-0386 (Tokio AsyncFd I/O safety). The lockfile updates
ctutils to 0.4.4 and Tokio to 1.53.3, the advisory-listed fixed versions. These
source dependency updates do not patch already installed binaries; rebuild and
deployment verification are required before treating the device as updated.

## Vault daemon registration (S-022)

The optional vault startup flags require a protected enrollment, a matching
active phone bond and the approved systemd runtime identity credential. Vault
characteristics use a separate root-owned, per-UID socket; never loosen the PAM
socket directory. Endpoint replacement/removal invalidates old transactions.
See `vault-channel.md` for the startup interface and
`../specs/threat/THREAT-2026-10-23-vault-runtime.md` for evidence and limits.
This source wiring is not evidence of live enrollment, biometric unlock after
restart, or durable phone-loss recovery. Those deployment gates remain open.

## Android vault approval boundary

The separately approved TLS identity store uses a non-biometric StrongBox
wrapping key, not the biometric vault key. A compromised running app can recover
the TLS identity; it still cannot export the vault hardware key or bypass its
per-operation biometric policy through that identity alone. See DEV-007 and
[the storage review](../specs/threat/THREAT-2026-10-23-phone-tls-storage.md).

The source Secret Service maintenance gate now passes after the reviewed,
vendored zbus 6 migration (`474a0ce`). The verifier and CLI were rebuilt and
deployed with recorded hashes in the
[migration assessment](../specs/audits/DEPENDENCIES-2026-10-23-secret-service.md)
which also records why the alternative synchronous crate was rejected. No
advisory suppression or fallback removal was added. This is not a claim that
all other artifacts or third-party dependencies have been upgraded.

The S-022 coordinator checks the complete enrolled binding before presenting a
hardware-biometric request. The non-exported approval screen receives only a
one-use in-process token; cancellation/disconnect invalidates it. The screen
closes after completion and reports "Approval sent", not "Vault unlocked".
Host tests cover native TLS handoff and UI failure paths, not live phone behavior.
Persisted enrollment/service attachment and deployment remain open; see
[the Android coordinator review](../specs/threat/THREAT-2026-10-23-vault-android-coordinator.md).
