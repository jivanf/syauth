# Security model

The hardened deployment uses a root-owned `syauth-presenced` system service. PAM connects through `/run/syauth/auth.sock`; the directory is root-only, the socket is mode 0600, and the daemon rejects non-root peer credentials before parsing a request. A successful PAM verdict requires a consistent Boolean result, `reason="ok"`, and a correctly sized proof from the daemon.

Each phone response is gated by Android strong biometric authentication. Pairing requires an explicit command and LE Secure Connections confirmation. Rotating BLE identifiers reduce passive tracking.

This protects against ordinary same-user malware replacing the verifier, malformed local responses, recorded-response replay, and opportunistic pairing downgrade. It does not protect against root or kernel compromise, Android TEE compromise, BLE radio jamming, or a sophisticated relay combined with a user approving an unexpected prompt.

Keep password authentication as the recovery path. Treat unexpected phone prompts as hostile. Revoke and re-pair after suspected root compromise or phone loss. The current root-owned disk key files are a target-host compromise risk; a keyring-backed migration remains a release-hardening item.

## Persistent vault unlock (S-022, not enabled)

The shared hybrid TLS policy and Android StrongBox key creator are implemented
but are not wired to the BLE vault channel or Bitwarden. See
[`vault-channel.md`](vault-channel.md). Never send vault material in existing PAM
frames or use the public-input `bond_key_from_pubkeys` output as an encryption
secret. Do not persist an unprotected vault key through Bitwarden's upstream
Linux Secret Service option as a substitute.

October 22 verification: 16 shared-channel tests pass (including actual hybrid
handshakes, certificate substitution, downgrade, tampering, replay and fragmented
input); the Rust workspace tests pass and the ARM64 Android library builds.
On the Pixel 7a, the StrongBox capability probe and production key creator reject
use without authentication and expose no exportable AES bytes. Successful
biometric encryption/decryption, real BLE transport and restart unlock remain
unverified. The test key is deleted in a finally block; no vault data is used.

`make lint` is not green: the dependency advisory gate reports unmaintained
`basic-toml` (via UniFFI 0.29.5), `zbus_names`, `zvariant`, and `zvariant_derive`
(via Secret Service/zbus 5). These are maintenance advisories, not evidence of an
exploited vulnerability. No advisory ignore was added. UniFFI is explicitly
pinned by SPEC §3.3 line 136; replacing that pin requires the repository's
spec-change approval procedure before regenerating Android bindings.
