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

After the USB reset and verifier restart, the phone connected at 11:55:31 and
completed service discovery plus all four CCCD reset/enable acknowledgements
at 11:55:33. BlueZ reported one advertisement and Connected=true. This recovery
sequence is evidence of restored service, not proof of the original root cause.

Installed acceptance checks then passed without entering a master password:

- Desktop process reopened locked with system authentication available. One UI
  request at 11:55:59 authenticated TLS at 11:56:00; phone approval returned the
  desktop to its Vault view. Android closed VaultApprovalActivity afterward.
- Firefox extension was explicitly locked through its account menu, then
  reopened. Its request at 11:57:35 authenticated TLS at 11:57:37. After phone
  approval, reopening the extension showed its unlocked search/add interface.
- Verification screenshots were limited to interface headers; no vault item
  was opened. No re-pairing, enrollment replacement, or key extraction occurred.

Full computer/browser/phone reboot and automatic adapter-reset recovery are not
proved by these checks; S-022 remains incomplete.

### Phone and Firefox restart acceptance

The subsequent authorized test restarted Firefox (old PID 3917 exited; new PID
842002) and rebooted the Pixel. The user unlocked/reconnected the phone's ADB at
192.168.0.8:43539. Android reported boot completion. Companion PID 11817 connected
at 12:01:53 and acknowledged all CCCD reset/enable writes at 12:01:55. The desktop
verifier remained PID 796775; no verifier restart or re-pairing was used in this
test. This proves reconnection after phone reboot in this run, not unattended
startup before the Android device's first unlock.

Bitwarden desktop was reopened as the native messaging host. The restarted
Firefox extension displayed its locked screen and initiated one request at
12:02:29. TLS authenticated at 12:02:31; the phone approval activity became
invisible at 12:02:33. After the request socket closed, reopening the extension
showed its unlocked search/add interface. No master password was entered and
no vault item was opened. Existing phone enrollment and encrypted unlock
material therefore survived the tested phone/browser restart sequence.

The earlier statement about untested phone/browser restarts is superseded by
this result. Full computer reboot and automatic adapter-reset recovery remain
unverified; the original radio-establishment root cause remains unresolved.

### Live unanswered-request timeout

On the installed builds, the explicitly locked Firefox extension started an
unlock at 12:05:35.352156, authenticated TLS at 12:05:36.140491, and was left
unanswered. At 12:06:35.352588 the verifier reported `error=Timeout`, matching
the fixed 60-second transaction deadline. The local request socket closed,
Android logged the approval activity becoming invisible, and the extension
still displayed its locked screen with the biometric button available. No
master password, approval, or second concurrent request was supplied.

The subsequent intended denial test did not start a request: window focus and
geometry changed during UI interaction. No denial success is claimed and no
request was pending at that check. Coordinate the desktop UI before retrying.

### Live explicit rejection

After the user confirmed readiness, one Firefox request started at 12:08:04.560903
and authenticated TLS at 12:08:05.420457. Android recorded biometric cancellation
at 12:08:07.042 and the approval activity becoming invisible at 12:08:07.406.
The request socket closed and the extension remained on its locked screen with
the biometric button available. This verifies that explicit cancellation does
not unlock the vault. A separate fresh request at 12:08:35 authenticated TLS at
12:08:36, demonstrating that cancellation released the channel reservation;
successful approval of that separate request is not established by this fact.

The unanswered 12:08:35 retry expired at 12:09:35 with Timeout. After the user
confirmed readiness to approve, a new Firefox request at 12:12:27.195927
authenticated TLS at 12:12:28.158658 and completed. Its socket closed, and the
extension's unlocked search/add interface was visually verified afterward.
Verifier PID 796775 remained unchanged across cancellation, timeout, and this
successful retry. Thus both negative outcomes released the channel for a later
successful phone-approved unlock; neither required re-pairing or daemon restart.

### Adapter lifetime repair

A second controlled USB reset captured BlueZ `InterfacesRemoved` for
`/org/bluez/hci0`, including Adapter1, GattManager1 and LEAdvertisingManager1.
The daemon previously waited only for Unix shutdown signals, leaving its
registrations stale after this event. The repair subscribes before GATT setup,
drains the runtime when the selected adapter is removed or added (including
late appearance), and exits with an error so the existing systemd
Restart=on-failure policy recreates registrations. Other adapters are ignored;
loss of the monitor stream fails closed. No authentication decision is cached
or bypassed by recovery. The selected-adapter removal and late-add tests were
observed failing before their respective implementation changes.

Implementation: `crates/syauth-transport/src/adapter_lifecycle.rs` and
`crates/syauth-presenced/src/runtime.rs`. Live automatic recovery remains to
be verified after deployment; the initial radio-establishment failure is not
claimed fixed by this lifecycle change.

Deployment of `d3b922d` passed 601 Rust tests with 19 gated skips and `make lint`.
The installed verifier SHA-256 is
`d0993b592a3743eb75beecf1a0319990f94484e96598891b25893b5ac672cd9e`;
the prior binary is retained in
`/usr/local/libexec/syauth-adapter-rollback.R3vXTW/syauth-presenced`.
At 12:22:32 a controlled adapter reset caused PID 1049762 to drain and exit 1.
Systemd automatically restarted it as PID 1054381 at 12:22:35 (NRestarts=1).
GATT, the vault listener, and one advertisement returned without a manual
restart. This verifies automatic registration recovery. The phone continued
reporting connection-establishment errors afterward, so end-to-end unlock
following this reset is not yet verified.

The phone subsequently recovered without another service restart: connected at
12:23:16, service discovery succeeded at 12:23:20, and all four CCCD writes were
acknowledged by 12:23:20.997. Thus the complete transport recovered automatically
after this controlled reset, although it took retries. A fresh biometric unlock
over that recovered connection remains the next live acceptance check.

That acceptance check passed at 12:30 Pacific: Firefox was explicitly locked,
then one request opened at 12:30:34.185305 and authenticated TLS at
12:30:42.423418. Following phone approval the request socket closed, and the
extension's unlocked search/add interface was visually verified. Verifier PID
1054381 was unchanged since its automatic adapter-loss restart. This proves
successful vault unlock after the tested automatic reset recovery, without
manual service restart or re-pairing. It does not establish the cause of the
earlier intermittent radio-establishment errors or full computer-reboot recovery.

- S-022 live reconnect and restart acceptance remains incomplete.
- Earlier acknowledged-CCCD reset tests cover subscription renewal, not this
  controller-level establishment failure.
- The adapter-lifecycle repair is committed in `d3b922d`, with regression tests
  and the live recovery evidence above. The initial radio-establishment cause
  remains unresolved.
