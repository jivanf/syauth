# S-022 local transport identity generation

## Scope and assets

Fresh local Ed25519 TLS identities for the desktop and phone; no vault keys,
enrollment consent, radio exchange, or persistent writes. The private PKCS#8
buffer is sensitive. The certificate is public and does not establish trust.
Root/kernel compromise and a compromised phone application remain outside this
boundary; DEV-006 and DEV-007 describe their consequences.

## Actors and STRIDE

Radio attackers, other desktop users, malicious callers, phone thieves and
compromised endpoints retain the capabilities in the S-022 channel reviews.

| Element | Spoofing / tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|
| Generator | AWS-LC randomness and rcgen signatures | No trust decision made | Wiping key owner; no Debug | Allocation/RNG failure propagates | Generated certificate is not consent |
| Native handle | Immutable certificate; single-use key transfer | No secret logging | Mutex-owned wiping buffer | Poison rejects access | No vault-key access |
| Enrollment caller | Must explicitly verify pins and binding | Explicit confirmation still required | Must encrypt before persistence | Interrupted setup must reject partial state | Not implemented by this generator |

## Abuse paths and stressors

Relay, replay, MitM and rogue bonding are not mitigated by generating a certificate:
the existing authenticated channel and explicit enrollment checks remain mandatory.
PAM configuration is unchanged. Phone theft still requires fresh hardware
biometrics for vault operations. Root extraction is an accepted DEV-006 risk.
Denial of unlock retains password recovery. Presence tracking is unchanged; this
module advertises nothing. AWS-LC performs signing; no custom comparison or crypto
is added. Additional stressors are RNG failure, certificate substitution, repeated
key extraction, concurrent extraction, dropped handles, caller exceptions,
unexpected logging, invalid clocks, interrupted storage and dependency changes.

## Findings and test mapping

- Identity freshness/bounds: `syauth-core/tests/vault_identity.rs`.
- Real generated identities must negotiate the mandatory mutually authenticated
  hybrid channel: `vault_tls::generated_identities_complete_mutual_hybrid_handshake`.
- Single-use transfer: `syauth-mobile/tests/vault_identity.rs`.
- Open S-022 enrollment gate: certificate creation alone does not prove local
  consent, peer identity, key storage or recoverability. Existing journey TC-09
  and TC-10 remain open; this artifact cannot close them.

## Residual risks

rcgen's `zeroize` feature wipes its serialized private-key allocation when wrapped
in `Zeroizing`; AWS-LC owns its internal signer memory. The returned native buffer
is wiping-owned until transfer. Generated UniFFI serialization and JVM copies are
not claimed to be universally wiped. The Kotlin recipient must immediately use
the approved TLS encrypted store and wipe its received array in a finally block.
The TLS identity is transport authentication, never biometric authorization.
