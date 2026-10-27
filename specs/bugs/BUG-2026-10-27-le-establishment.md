# BUG-2026-10-27: BLE connection establishment fails before authorization

## Summary

The installed Pixel companion retries the desktop BLE connection but cannot
establish a usable link, so no authorization prompt can be delivered.

## Reproduction

- Method: observation of the installed integration on 2026-10-27, Pacific time.
- Desktop verifier PID: 594312; installed build from commit 474a0ce.
- Android process: 6295; installed reconnect fix from commit 04d1a5e.
- `bluetoothctl info 24:95:2F:DB:64:96` reports bonded, not blocked, disconnected.
- BlueZ Adapter1 Powered is true; LEAdvertisingManager1 ActiveInstances is 1.
- ADB remains connected; Android global bluetooth_on is 1.
- At 11:39:11 Android records CONNECTION_TIMEOUT for the link established
  at 11:37:22. At 11:47:02.026 its controller reports connection complete,
  followed at 11:47:02.126 by failure to read remote features with
  HCI_ERR_CONN_FAILED_ESTABLISHMENT. Disconnection reason is 0x3e.
- Companion receives status 147 and 133, then retries through its watchdog.
- At 11:47:41 the same remote-feature failure recurs.
- Read-only diagnostics: `adb logcat`, `adb shell dumpsys bluetooth_manager`,
  `bluetoothctl info`, and BlueZ D-Bus property reads.

## Expected Behavior

The paired phone reconnects and acknowledges both notification subscriptions
before an authorization request is attempted.

## Actual Behavior

The BLE link fails before the application authorization exchange. ADB availability
does not establish BLE availability. No duplicate vault request was launched.

## Root Cause Analysis

Unresolved. The observations locate this failure before application protocol
processing; they do not distinguish RF conditions, controller/stack behavior,
or connection lifecycle defects. Both radios being enabled does not prove a
working radio link. A nonprivileged `btmon` capture failed with Operation not
permitted, so no desktop HCI trace is available for this observation.

## Fix

None claimed. The user was asked to place the phone beside the desktop antenna
for a controlled proximity check. Preserve bonding and enrollment; do not
re-pair or weaken authentication to mask this failure. Obtain corresponding
desktop HCI evidence if the near-antenna failure persists.

## Traceability

### Near-antenna follow-up

The user confirmed the phone was beside the antenna and authorized desktop and
Firefox UI acceptance tests. At 11:51–11:54 the link still failed. A desktop
radio off/on cycle, phone radio off/on cycle, and verifier restart did not
restore it during observation. Pairing and enrollment were preserved. The
restarted verifier (PID 781370) registered GATT and its vault listener normally.
The desktop app reopened at its locked screen with system authentication
available, but no vault request was initiated without a working link.

Privileged bounded controller captures became available. Filtered output showed
successful controller commands but no usable connection-completion evidence;
this is inconclusive and does not establish a hardware defect. The host exposes
one Intel 8087:0a2b Bluetooth USB interface. A clean companion process restart is
the next isolated check; it does not clear application data or keys.

The companion restart (PID 11845) also failed to establish the link. A targeted
`usbreset 8087:0a2b` at 11:55:03 completed, but the kernel logged
`Reading supported features failed (-16)` and `Error reading debug features`.
These messages do not independently prove the cause of the original failure.
After reset, BlueZ reported Powered=true and ActiveInstances=0: advertising had
not recovered within the 20-second observation. The verifier was restarted to
restore its registration. This adapter-reset recovery failure must be tested
separately from notification resubscription and original link establishment.

- S-022 live reconnect and restart acceptance remains incomplete.
- Earlier acknowledged-CCCD reset tests cover subscription renewal, not this
  controller-level establishment failure.
- No regression test or fixed-in commit exists yet.
