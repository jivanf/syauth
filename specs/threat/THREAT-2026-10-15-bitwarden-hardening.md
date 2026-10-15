# THREAT-2026-10-15: Bitwarden phone-biometric integration

## 1. Scope

In scope: PAM client, root-owned presence verifier, Unix socket, BLE transport, pairing/revocation CLI, Android companion, bond storage, polkit/Bitwarden authentication path.

Out of scope: compromised kernel or root account, Android OS/TEE compromise, physical desktop-chassis attacks, Bitwarden's internal vault cryptography, and radio jamming.

## 2. Assets and actors

| Asset | Importance |
|---|---|
| Bond key and phone public key | Permit verification of the bonded phone |
| PAM verdict | Can authorize a polkit request |
| Android signing key | Gates each response behind strong biometric |
| Password fallback | Prevents BLE failure from becoming lockout |

Actors: remote network attacker; nearby radio attacker; two-ended relay attacker; same-user malware; different local user; phone thief; desktop thief; and root attacker (already outside the security boundary).

Trust boundaries: BLE air interface; Android app/Keystore; root daemon/BlueZ system bus; root PAM client/root daemon socket; persistent root-owned state.

## 3. STRIDE matrix

| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| BLE link | T-006 relay | T-007 frames | T-010 audit | T-008 tracking | T-009 jamming | T-006 relay |
| Bond store | T-003 daemon trust | T-004 disk keys | T-010 audit | T-004 disk keys | T-009 deletion | T-004 extraction |
| Pairing UI | T-005 rogue bond | T-005 downgrade | T-010 audit | low | T-009 spam | T-005 rogue bond |
| PAM module | T-001 verifier spoof | T-002 response mismatch | T-010 audit | low | T-009 timeout | T-001/T-002 |
| CLI | T-005 pairing | T-004 state writes | T-010 audit | T-004 keys | T-009 revoke | T-005 |
| Android companion | T-006 prompt spoof | T-007 response | T-010 audit | T-008 presence | T-009 OS kill | T-006 |
| System config | T-001 unit spoof | T-003 unit edit | T-010 audit | low | T-009 stop | T-003 |

## 4. Canonical abuse paths

1. Relay attack: partially mitigated by explicit auth-per-use strong biometric; distance bounding is absent. Accepted residual risk.
2. Replay: mitigated by fresh nonces, response verification, and replay tests.
3. Pairing MitM: mitigated by mandatory LE Secure Connections numeric comparison; real-radio validation remains required.
4. Rogue bonding: mitigated by explicit CLI pairing plus phone confirmation.
5. PAM misconfiguration: password fallback is required, but live stack editing is blocked until `pamtester` validation and rollback are available.
6. Phone theft: mitigated by `AUTH_BIOMETRIC_STRONG`, auth-per-use, and no device-credential fallback.
7. Root key extraction: accepted; root compromise is outside scope and requires revocation.
8. Denial of unlock: password fallback is retained; BLE jamming remains possible.
9. Presence tracking: rotating UUID mitigates stable identifier tracking.
10. Key side channel: tag comparison uses constant-time primitives; disk persistence is tracked separately.

## 5. Findings

| ID | Severity | Finding | Status / mitigation |
|---|---|---|---|
| T-001 | critical | User-owned daemon can impersonate verifier | Mitigated by DEV-005 root service, `/run/syauth` 0700, socket 0600, UID 0 peer check |
| T-002 | critical | PAM trusted `reason="ok"` while ignoring verdict/proof | Mitigated; consistency regression tests |
| T-003 | high | Root service increases privileged code surface | Accepted with systemd sandboxing; audit before deployment |
| T-004 | high | Bond keys are plaintext root-owned files, contrary to older keyring claims | Open; migrate to kernel keyring/libsecret wrapping before general release; target-host risk reduced by 0700/0600 ownership |
| T-005 | high | Pairing requires human comparison and downgrade resistance | Mitigated in code; real-radio test pending |
| T-006 | high | Low-latency BLE relay remains possible after user approves a plausible prompt | Accepted residual risk; prompt must identify host and system-auth purpose |
| T-007 | high | Protocol differs from older ML-KEM/AEAD specification text | Open documentation/protocol reconciliation; current Ed25519+BLAKE3 design must not be represented as post-quantum |
| T-008 | medium | BLE advertisements reveal presence | Mitigated by per-minute UUID rotation; MAC-layer metadata remains residual |
| T-009 | medium | BLE, service, or phone unavailability denies biometric path | Mitigated by password fallback |
| T-010 | low | Cross-device audit trail is incomplete | Open, documentation-only; desktop append log exists |

## 6. Test mapping

- T-001: `socket_smoke::rejects_non_matching_peer_credential`, system-unit contract test.
- T-002: `authenticate_rejects_ok_reason_with_false_verdict`, `authenticate_rejects_success_without_signature`.
- T-005: `pair_lesc_test` downgrade tests; real-radio cases remain ignored until deployment validation.
- T-009: PAM daemon-missing and timeout cases.
- T-004/T-006/T-007/T-010: explicit release blockers or accepted/doc-only risks as identified above.

## 7. Accepted residual risks

- A root compromise can extract verifier state or replace PAM/system units; revoke the phone bond after suspected root compromise.
- BLE can be jammed; the password remains the recovery path.
- Explicit biometric confirmation prevents silent relay but does not cryptographically measure distance. The user must reject unexpected prompts.
- Bitwarden and polkit may still require a master password after logout, key-state loss, upgrade, or policy change; this integration does not weaken Bitwarden vault encryption.

