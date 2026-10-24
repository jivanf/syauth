# S-022 GATT registration retirement

## Scope, assets and actors

Extends [the lifecycle review](THREAT-2026-10-23-vault-lifecycle.md), retaining
its actors and system boundaries. This review covers an endpoint retained by
in-flight transactions after its registration owner removes or replaces it.
Assets are transaction validity and transient encrypted traffic. Delayed BlueZ
callbacks are untrusted lifecycle input, not authorization to undo retirement.

## STRIDE and domain abuse paths

Spoofing, tampering and elevation: a permanent retired flag prevents delayed
activation from admitting transactions or packets. Information disclosure:
transaction checks reject retired endpoints; already submitted bytes cannot be
recalled. Denial of service: retirement is idempotent and aborts the event task.
Repudiation: live audit-event wiring remains open as in the parent review.

Relay, replay, pairing MitM, rogue bonding, PAM misconfiguration, phone theft,
root extraction, denial-of-unlock, tracking and timing side channels retain the
parent review's mitigations and residual risks. No wire format, crypto primitive,
pairing policy, biometric gate or password fallback changes here.

## Findings and tests

V4 registration lifecycle: mitigated at the endpoint API, not closed at runtime.
An active connection flag alone can be overwritten by delayed activation.
`retirement_cannot_be_reversed_by_delayed_activation` reproduced successful
admission after retirement before the permanent flag was added.
`retirement_rejects_ingress_after_delayed_activation` reproduced packet acceptance.
Both now reject, and `retirement_invalidates_an_active_transaction` verifies
existing reservations fail. Tests use the radio boundary, never vault secrets.

## Residual risks and open deployment gates

The registration owner must call retirement on replacement/removal; this wiring
is not yet deployed. Retirement does not persist revocation or delete enrollment
metadata. In-flight radio writes may already have submitted encrypted bytes;
post-write lease checks reject success after retirement but cannot recall bytes.
Root/endpoint compromise and best-effort cancellation delivery remain unchanged.
