# Security model

The hardened deployment uses a root-owned `syauth-presenced` system service. PAM connects through `/run/syauth/auth.sock`; the directory is root-only, the socket is mode 0600, and the daemon rejects non-root peer credentials before parsing a request. A successful PAM verdict requires a consistent Boolean result, `reason="ok"`, and a correctly sized proof from the daemon.

Each phone response is gated by Android strong biometric authentication. Pairing requires an explicit command and LE Secure Connections confirmation. Rotating BLE identifiers reduce passive tracking.

This protects against ordinary same-user malware replacing the verifier, malformed local responses, recorded-response replay, and opportunistic pairing downgrade. It does not protect against root or kernel compromise, Android TEE compromise, BLE radio jamming, or a sophisticated relay combined with a user approving an unexpected prompt.

Keep password authentication as the recovery path. Treat unexpected phone prompts as hostile. Revoke and re-pair after suspected root compromise or phone loss. The current root-owned disk key files are a target-host compromise risk; a keyring-backed migration remains a release-hardening item.
