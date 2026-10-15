# BUG-2026-10-15: Unexpected Unix-socket peers reach the verifier

## Summary
The presence daemon logs an unexpected `SO_PEERCRED` UID but continues processing its authentication request.

## Reproduction
- Method: test
- Test: `crates/syauth-presenced/tests/socket_smoke.rs::rejects_non_matching_peer_credential`
- Command: `cargo test -p syauth-presenced --test socket_smoke rejects_non_matching_peer_credential -- --exact`
- Evidence: the test received `Challenge { ok: false, signature: None, reason: "not-implemented" }` instead of EOF.

## Expected Behavior
A connection whose kernel-reported UID does not match the configured verifier client UID is closed before decoding or dispatching a request.

## Actual Behavior
The mismatch is logged as a warning and the request reaches the dispatcher.

## Root Cause Analysis
`handle_connection` treated the kernel credential check as advisory. It explicitly admitted root and `nobody`, then merely logged every other mismatch before dispatching the request. Socket mode `0600` could not uphold the intended identity invariant if the path or namespace permissions were ever exposed.

## Fix
Reject every peer except the configured UID or root before reading a frame. Root remains permitted for the existing PAM process model; the planned system verifier will configure UID 0 and therefore accept only root.

## Traceability
- Failing test: `crates/syauth-presenced/tests/socket_smoke.rs::rejects_non_matching_peer_credential`
- Fixed in: `crates/syauth-presenced/src/server.rs`

