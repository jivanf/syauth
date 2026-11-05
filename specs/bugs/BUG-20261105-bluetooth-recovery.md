# BUG-20261105: Bluetooth daemon crash recovery is slow and opaque

## Evidence

On 2026-11-05 at 11:20:38 PST, `bluetoothd` 5.87-2 terminated with
`SIGSEGV`. The running verifier then reported `Bluetooth adapter lost; restart
required` and systemd restarted it at 11:20:41. Android re-established the LE
link at 11:21:44 and completed GATT subscription at 11:22:04. Recovery was
automatic, but the phone UI did not distinguish recovery from readiness and the
reconnect cadence allowed an 86-second outage.

## Required behavior

- After an established GATT link is lost, retry immediately before entering the
  periodic reconnect cadence.
- Keep periodic retries active until the link and subscriptions are ready.
- Expose disconnected, connecting, discovering, subscribing, and ready states
  in the Android UI.
- Keep the root verifier under systemd restart supervision after BlueZ loss.
- Verify the behavior with unit tests and a live adapter-reset acceptance test.

## Acceptance evidence

- Android unit tests cover immediate retry and readiness transitions: passed.
- Full Android unit suite and debug APK assembly: passed.
- Full Rust workspace suite and `make lint`: passed.
- Live BlueZ restart: passed on 2026-11-05. systemd stopped the verifier with
  BlueZ, restarted BlueZ at 12:08:30 PST, restarted the verifier in the same
  transaction, and accepted its GATT registration at 12:08:31. Android logged
  the established-link loss, issued its first forced reconnect after one
  second, connected at 12:08:41, completed service discovery and descriptors,
  and the verifier logged `phone subscribed` at 12:08:49. Total automatic
  recovery was 20 seconds with no manual service or application intervention.
