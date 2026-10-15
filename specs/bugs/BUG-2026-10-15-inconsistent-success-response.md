# BUG-2026-10-15: PAM trusts the textual success reason alone

## Summary
The PAM client grants authentication whenever a daemon response says `reason="ok"`, without requiring `ok=true` and a correctly sized signature proof.

## Reproduction
- Method: test
- Tests: `crates/syauth-pam/src/auth.rs::tests::authenticate_rejects_ok_reason_with_false_verdict` and `authenticate_rejects_success_without_signature`
- Command: `cargo test -p syauth-pam authenticate_rejects_ -- --nocapture`
- Evidence: both malformed responses produced `AuthOutcome::Success` and failed the fail-closed assertions.

## Expected Behavior
PAM success requires a mutually consistent response: `ok=true`, `reason="ok"`, and a signature field of exactly `SIGNATURE_LEN` bytes.

## Actual Behavior
Only `reason` is consulted; `ok` and `signature` are ignored.

## Root Cause Analysis
`authenticate_inner` destructured only the `reason` field and mapped `"ok"` directly to `PAM_SUCCESS`. The Boolean verdict and signature proof were discarded.

## Fix
Require successful responses to contain all three mutually consistent fields (`ok=true`, `reason="ok"`, and exactly `SIGNATURE_LEN` proof bytes). Contradictory responses fail closed as `invalid-response`.

## Traceability
- Failing tests: `crates/syauth-pam/src/auth.rs::tests::authenticate_rejects_ok_reason_with_false_verdict`, `authenticate_rejects_success_without_signature`
- Fixed in: `crates/syauth-pam/src/auth.rs`
