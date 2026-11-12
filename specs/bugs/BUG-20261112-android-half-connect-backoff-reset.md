# BUG-20261112: Android half-connect resets retry backoff

## Evidence

On 2026-11-12 the Pixel displayed `Connecting to syauth…` while the desktop
daemon was active and advertising. After installing the existing reconnect
backoff build, Android repeatedly logged a successful physical GATT connection
followed by discovery timeout status 147. Every disconnect was recorded as
`failure=1` and scheduled after 1000 ms, proving that
`STATE_CONNECTED` reset the counter before the syauth notification channel was
usable.

## Falsification condition

If a connection that reaches `STATE_CONNECTED` but disconnects before the
challenge CCCD is enabled retains the prior failure count and delay, this
hypothesis is false.

## Required behavior

- Do not reset reconnect backoff on physical connection alone.
- Reset it only after the challenge notification CCCD is enabled successfully.
- Keep the first retry fast after a previously usable link is lost.
- Preserve the existing bounded 1, 5, 15, and 30 second retry schedule.

## Acceptance

- A unit test proves a half-connection preserves the capped delay.
- The same test proves a completed challenge subscription resets the next retry
  to one second.
- The updated APK installs without clearing the existing bond or vault
  enrollment and restores a live challenge subscription.

## Verification

- `PersistentGattClientTest` passes with an explicit half-connected GATT
  handle that retains the capped retry delay until challenge subscription.
- All Android debug unit tests pass and the debug APK assembles successfully.
- The APK was installed over the enrolled app with `adb install -r`; Android
  then logged a successful GATT connection, service discovery, MTU 517, and
  notification enablement for both the syauth challenge and vault channels.
