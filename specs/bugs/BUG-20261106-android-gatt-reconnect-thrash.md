# BUG-20261106: Android GATT reconnect loop thrashes after link loss

## Evidence

On 2026-11-06 the desktop verifier remained active and its Bluetooth adapter
continued advertising, while the Pixel's foreground syauth service remained
alive. Android logged repeated direct GATT failures with status 147 followed by
status 133 for the same handle. After every failure the client scheduled another
forced connection after one second. The loop repeatedly closed and recreated
GATT clients until a connection eventually completed at 12:15:31 and subscribed
at 12:15:36. No re-pairing or verifier restart was required.

## Required behavior

- Keep one fast retry after a previously healthy link is lost.
- Back off successive fresh-handle failures to 5, 15, then 30 seconds, capped
  at 30 seconds while the peer remains unreachable.
- Count duplicate disconnect callbacks for one GATT handle as one failed
  attempt.
- Reset the backoff after a connection succeeds.
- Preserve the existing persistent foreground service, pairing, discovery,
  subscription, and biometric authorization behavior.

## Acceptance

- JVM tests pin the retry sequence, duplicate-callback handling, cap, and reset.
- The Android unit suite and debug APK assembly pass.
- The updated APK is installed without clearing application data.
- A controlled link interruption recovers automatically and the verifier
  observes a fresh phone subscription.
