# S-022: persistent vault channel

Current status (October 27): installed on the original Arch/Pixel setup, with
real enrollment, desktop-process restart unlock and Firefox lock/phone unlock
verified. Android `04d1a5e` repairs notification resubscription; host `474a0ce`
passes the source maintenance gate and is deployed. Phone and Firefox restarts,
explicit cancellation, unanswered-request timeout, and a subsequent successful
unlock have also passed on the installed builds. Automatic adapter-reset
recovery followed by a successful Firefox unlock has passed. Isolated recovery
checks below passed. Full computer reboot followed by desktop and Firefox
phone-approved unlock passed at 13:18–13:19 Pacific. A combined replacement
deployment on a second physical phone remains unverified. No spare phone is available; the user authorized isolated
recovery tests without revoking the working Pixel. The sections below include historical implementation
checkpoints; their earlier "not installed" statements describe those dates.
This is an additive channel;
the existing version-1 PAM frames must never carry vault secrets. In particular,
`bond_key_from_pubkeys` derives its output from public inputs and is not an
acceptable confidentiality key for this feature.

### Isolated recovery evidence — October 27

Post-computer-reboot checkpoint: boot ID changed to
`e05e33dc-4b47-4777-b5f6-5553f53374fe`. The verifier started automatically at
13:14 Pacific as PID 582 with zero restarts, retried initial BlueZ readiness,
registered GATT and opened the vault listener. The desktop opened locked with
system authentication available. Its request at 13:16:18 failed at 13:16:40
with `Unavailable`, `awaiting_approval=false`, before TLS authentication was
logged. The phone had connected but was disconnected afterward. The request
socket closed and the vault stayed locked. No second request was started.
ADB was unavailable (the prior address refused connection and mDNS found none),
so phone-side diagnosis requires reconnection. Full reboot unlock remains open.

The subsequent retry passed after the user moved the phone near the antenna
and reconnected ADB. Desktop request 13:18:12.948313 authenticated TLS at
13:18:19.865490; its socket closed and the unlocked Vault header was observed.
Firefox request 13:18:53.652589 authenticated TLS at 13:18:56.195107; its socket
closed and the unlocked extension Add/account controls were observed. Android
closed both approval activities. No Bitwarden master password, re-pairing or
manual verifier restart was used after this computer boot. PID 582 remained
unchanged with NRestarts=0. This verifies restart-persistent unlock on this
computer. Distance is a possible explanation for the first disconnect, not a
proven radio root cause; reliable range is not guaranteed.

Bluetooth off/on was verified on the installed Pixel: the screen changed to
“Bluetooth is off. Turn it on to receive approval requests.” and then
“Bluetooth is on. Ready for approval requests.” without restarting the app.
The phone connected at 12:43:58 Pacific and renewed notifications. A desktop
request at 12:44:27 authenticated TLS at 12:44:28, completed after fingerprint
approval, and displayed the unlocked Vault header. Android closed the approval
activity at 12:44:31. No manual verifier restart or re-pairing was needed.

The user successfully unlocked the installed desktop app with the master
password after an explicit UI lock, without a phone authorization request.
This verifies conventional local fallback on the current installation; it does
not establish account two-factor recovery on a new device.

`VaultBiometricRoundTripTest#replacementKeyRejectsRetiredCiphertextAndAcceptsFreshData`
passed on the Pixel with four genuine fingerprint approvals (`OK (1 test)`,
10.939 seconds). It encrypts synthetic data, deletes its disposable old key,
checks that the missing key cannot be used, verifies that a replacement StrongBox
key rejects the old ciphertext, then encrypts and decrypts fresh data with the
replacement key. Both test aliases are deleted in `finally`. The working
enrollment and its keys are not changed. This exercises replacement keys on one
physical phone, not migration to a second phone or account recovery.

The publication test additionally retires its old directory by rename, syncs
the parent, and publishes a fresh confirmed enrollment for a different signing
identity. It rejects an old response and overwriting the active destination,
preserves the retired metadata, and checks that account binding stays the same
while host and enrollment identifiers change. This isolated procedure passed;
the combined real-phone replacement UI flow is not claimed verified. The full
Rust suite passed 601 tests (19 gated skips), and `make lint` passed after this
test extension. The gated publication test was also run explicitly as root.

The root-isolated tests `protected_bond_selection_rejects_unknown_revoked_and_public_files`
and `response_review_binds_original_offer_and_current_confirmed_phone` also
passed. Their temporary stores verify rejection of revoked/unknown peers,
unsafe permissions, mismatched offers and host identities. They do not revoke
the installed Pixel. `publication_requires_compared_record_and_refuses_existing_destination`
also passed: publication requires the compared fingerprint and current valid
bond, rejects symlinks and existing destinations, and creates root-only files.
Android test APK assembly passed; the JVM test task remained
up-to-date. Keep the full replacement-provisioning and computer-reboot gates open.

Adapter removal invalidates BlueZ registrations. The verifier's lifecycle
monitor drains requests and exits nonzero on a selected-adapter removal or
appearance event, allowing systemd's existing restart policy to recreate them.
The installed unit also uses `PartOf=bluetooth.service`, so an explicit or
automatic BlueZ restart restarts the verifier in the same transaction. Keep
`Restart=on-failure` enabled. Android retries one second after an established
link drops, then retains the periodic reconnect cadence until GATT discovery
and notification subscription are ready. Recovery never approves a pending unlock;
interrupted requests must fail and callers must initiate a fresh request.
See [live recovery evidence](../specs/bugs/BUG-2026-10-27-le-establishment.md)
for the distinction between deployed acceptance results and pending checks.

Verification commands for the implemented prerequisites:

```sh
cargo test -p syauth-core --test vault_tls
make test
make lint
ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.3.11579264 cargo ndk -t arm64-v8a build -p syauth-mobile --release
```

The NDK path above is specific to the original host; select the installed NDK
on another computer. On an explicitly authorized Android device, build/install
the debug app and instrumentation APK, then run only
`com.sy.syauth.android.VaultHardwareCapabilityTest` with AndroidJUnitRunner.
This creates disposable keys, never enrolls a vault, and deletes test aliases.
See `security.md` for the current failing dependency gate. Do not bypass it.

The shared Android session is exported by `crates/syauth-mobile/src/mobile.udl`.
Its live synthetic-device test and ownership review are documented in
`../specs/audits/FFI-2026-10-22-vault-session.md`. The test's ADB loopback bridge
is not a runtime transport or enrollment mechanism. Runtime remains BLE-only.

## Cryptographic contract

Before publishing enrollment, the desktop can validate its pending encrypted
identity in memory with `PendingEnrollment::validate_response_identity`. This
checks the protected offer, current bond and host certificate/key match, without
installing anything. The helper accepts encrypted credentials up to 4096 bytes;
oversized or corrupt credentials fail closed. It is not a replacement for the
user's two-sided fingerprint comparison or service activation.

### Confirming a reviewed phone response

After preparing/importing/exporting the public exchange, run the confirmation
command in an interactive terminal as root. Substitute the actual protected
pending directory, public response path and existing peer identifier:

```sh
sudo syauth confirm-vault-enrollment /path/to/phone-response.bin \
  --pending /var/lib/syauth/vault-pending \
  --peer EXISTING_PEER_ID \
  --destination /var/lib/syauth/vault-confirmed
```

Compare the complete displayed fingerprint with the phone, confirm enrollment
on the phone, then type the exact `CONFIRM` phrase shown by the terminal. Do not
pipe an answer or confirm a mismatch. Cancellation, EOF and wrong answers write
nothing. The command rechecks the protected bond after the prompt. It publishes
`syauth-vault-host.cred` (encrypted transport identity) and `enrollment.json`
(public confirmed metadata) in a new 0700 directory, with 0600 files. No vault
password or vault key is part of this file exchange.

Existing destinations are never overwritten. After a storage failure, preserve
the pending and partial confirmed state for inspection; do not point the service
at it or blindly delete/recreate keys. Phone confirmation may already have
succeeded, so restarting the exchange can require explicit phone recovery.
Successful publication does not enable the verifier, prove a live phone TLS
connection, or verify Bitwarden restart unlock. Those deployment and acceptance
steps remain unfinished.

### Public host offer format

The proposed file exchange uses `SYVOFR01`, encoded as a two-byte big-endian
ASCII length followed by that eight-byte magic; then three four-byte big-endian
length-prefixed byte fields (canonical binding, confirmed phone signing identity,
host TLS certificate); then four two-byte length-prefixed printable-ASCII strings
(desktop Bluetooth address, phone vault-key alias, host label, account label).
Bounds and validation match the final `SYVENR01` record; the phone certificate is
absent because the phone generates its identity locally. No private key is part
of either file. A host offer is not an enrollment and must not activate runtime.

The phone must import only on explicit user action, check the current bond, create
a memory-only draft, export the complete public record and show its full digest.
The desktop must compare the returned fields against its original pending offer
and host key before showing the complete digest for explicit confirmation on both
devices. Replacing a transported offer and hash together must not establish trust.
This format contract does not claim the UI or host provisioning is implemented.

Android `VaultEnrollmentOffer.decode` now implements this bounded, canonical
parser. `createDraft` requires the offer to match the existing phone bond and
refuses existing/partial public enrollment before generating a local TLS identity.
It does not install anything. Malformed DER is still rejected by native TLS at
the installer boundary. The shared Rust `encode_host_offer` now emits the same
canonical format from validated public fields and matches the Android fixture
byte-for-byte. Its validation shares the final-record identity checks and rejects
non-ASCII/control labels before encoding. It does not generate host identities,
save a credential, write a file or authorize enrollment. Host provisioning, the
file-picker/export UI and final confirmation/commit remain required; this is not
a usable setup flow.

The verifier's `vault_enrollment::EnrollmentMetadata::load` reads only a bounded
public JSON record from an absolute path with non-writable root-owned directory
ancestors. It rejects symlinks, non-regular files, hardlinks, non-root ownership,
group/other file permissions and files larger than 64 KiB. The version-one schema
rejects unknown/duplicate fields and bounds each public certificate to 4096 bytes.
It contains UID, account/host/enrollment/phone identity bindings, Bluetooth address
and two public certificates. It does not establish consent merely by parsing.

`prepare_tls` retrieves the existing host identity from the secret backend under
`vault-tls-host:<host-identity-hex>` and builds the shared mandatory TLS policy.
Missing, invalid or certificate-mismatched keys fail closed; no private key is
stored in the JSON file or silently regenerated. Enrollment provisioning and
durable secret-backend initialization are still open runtime requirements. This
loader/API description is not a completed setup procedure.

`EnrollmentMetadata::from_phone_record` maps the validated Android public record
to the verifier schema without writing it or authorizing enrollment. The phone
Bluetooth address must come from the existing desktop-side bond: the address in
the phone record refers to the desktop and must not be copied into that field.
UID `0xffffffff` is rejected consistently by the Android binding, shared reader
and verifier metadata loader. Before persisting a converted record, provisioning
must check its binding and certificates against the pending host identity and
the explicitly confirmed exchange. Conversion alone does none of those checks.

### Daemon startup interface

The daemon now accepts `--vault-enrollment PATH --vault-credential PATH` together.
Neither flag is enabled by default. The metadata's `phone_identity` is the exact
32-byte phone signing public key in the active bond record; a missing, revoked or
different bond disables vault startup. Fake-peripheral mode never initializes
vault credentials. The credential path must be systemd's protected decrypted
runtime credential, supplied with `LoadCredentialEncrypted` (DEV-006), not a
plaintext key kept on disk.

After credential validation, the daemon attaches the separate vault characteristics
only to that peer's service. It binds `/run/syauth-vault/<uid>.sock` as root,
assigns it to the enrolled UID with mode 0600, and preserves the existing PAM
socket. Deployment must create `/run/syauth-vault` root:root, mode 0755, and permit
that directory in the systemd service's `ReadWritePaths`. Keep `/run/syauth` at
0700; do not change its mode to make the vault socket reachable. Provision the
separate directory at boot, for example through a root-owned tmpfiles rule.

Rebuilding the GATT application retires the old endpoint before removing its
registration. Later requests follow the newly registered endpoint; an unavailable
endpoint returns unavailable, never a cached plaintext key. Removing the enrolled
peer drops its vault registration for the daemon lifetime. Re-adding that peer
does not silently re-enable this registration. Shutdown revokes the listener and
removes its socket. Enrollment-file changes currently require a service restart;
durable phone-loss revocation must remove enrollment and disable its startup flags.

Startup rejection logs `vault startup rejected; vault unlock disabled`; a socket
binding failure logs `vault listener startup rejected; vault unlock disabled`.
These failures leave the existing PAM path intact. Registration and listener
wiring are source-tested, not deployed or live-radio verified. Confirmed identity
provisioning, Android approval coordination and restart/recovery tests remain open.

### Approved encrypted boot identity (DEV-006)

On October 23 the user approved a root-only encrypted systemd credential for the
desktop TLS identity. `EnrollmentMetadata::restore_tls_credential` now provides
the loader: it requires root, validates the ancestor chain and private regular
file, reads at most 64 KiB into a wiping owner, and verifies the key against the
enrolled certificates before putting it in the kernel session keyring. A matching
existing identity is reused; a conflicting existing identity is not overwritten.
Read/write failures return an opaque error and do not select a fallback backend.

Deployment must supply this file using `LoadCredentialEncrypted=` and isolate the
daemon's session keyring with `KeyringMode=private`. The loader receives the
decrypted runtime file; it cannot independently prove how systemd provisioned it.
Do not configure `LoadCredential=` with a plaintext disk key. The encrypted source
and systemd host encryption key must be root-only. No usable TPM is confirmed on
the original host, so host-bound encryption does not resist root compromise or
theft of both encrypted credential and host encryption key.

The optional template is
`crates/syauth-presenced/dist/syauth-vault.conf`. It assumes the root-owned base
service and the confirmed directory shown above; review any local ExecStart
customizations before using it. Do not install it until the confirmed files and
phone enrollment are valid and the verifier includes `VaultSocket::prepare_directory`.
The template adds a separate systemd-managed `/run/syauth-vault` directory while
retaining `/run/syauth` at 0700. Both start private; the verifier validates and
changes only the vault directory to 0755. Individual UID-owned sockets remain
0600, with peer UID and account checks. Do not broaden the PAM directory mode.
An ExecStartPre chmod does not work: systemd resets modes before the main process.

For an already confirmed setup, the intended installation path is
`/etc/systemd/system/syauth-presenced.service.d/50-vault.conf`, owned by root.
Review it with `systemctl cat syauth-presenced` and validate the composed unit
before daemon-reload/restart. A missing or invalid encrypted credential can make
systemd refuse the entire service before the daemon starts; preserve the existing
password/PAM recovery path. To roll back this optional integration, remove only
that drop-in, reload systemd and restart the base verifier. Keep confirmed keys
and metadata for inspection; do not delete or regenerate them as a retry strategy.

The template and actual credential/keyring/socket primitives were tested using
disposable services, including two fresh starts. The installed daemon and machine
reboot still require acceptance testing; this template is not yet deployed.

Only the desktop TLS identity belongs here, never a master password, raw vault
key or phone hardware key. Fresh phone biometric approval remains mandatory.
Provisioning, service deployment and actual boot restoration are not yet verified;
the loader tests use synthetic identities and substitute the storage boundary.
See [DEV-006](known-gaps.md) for the approval and closure conditions.

`vault_credential::encrypt_host_identity` now prepares the encrypted credential
in memory using `/usr/bin/systemd-creds encrypt --with-key=host` and the fixed
credential name `syauth-vault-host`. It requires root and a bounded Ed25519 PKCS#8
identity; the private input uses stdin, not arguments or a plaintext file. The
child environment is cleared, diagnostics are suppressed, its exit deadline is
five seconds, and unfinished children are killed/reaped. The returned bytes are
encrypted, but the provisioning caller must still save them root-only and bind
them to the confirmed enrollment. No live credential has been provisioned by
adding this helper. The existing root/offline-host-key limitation is unchanged.
The opt-in root integration test also checks actual systemd rejection of a
corrupted encrypted credential with no plaintext output, alongside the successful
round trip and wrong-name rejection. This does not verify installed boot recovery.

`vault_pending::PendingEnrollment` prepares and reopens an inactive root-only
bundle containing the original public offer, selected phone address and encrypted
host identity. Preparation uses fresh random host/enrollment identifiers and a
fresh locally generated TLS identity, refuses replacement, and writes readiness
last. Missing readiness or invalid storage fails closed. Its library caller must
still load the trusted current bond/account, check for active enrollment and run
the explicit confirmation exchange. No runtime activation is provided by this
storage API. Incomplete directories require explicit recovery;
do not delete or replace them automatically.

The `syauth prepare-vault-enrollment` command now exposes preparation only. It
requires root, an explicitly selected protected bond, the vault user's UID and
account digest, an already-paired BlueZ phone, a powered adapter, an absent active
metadata path and a fresh pending directory. It does not power an adapter, pair a
device, change a service or grant consent. Run `--help` for required arguments:

```sh
syauth prepare-vault-enrollment --help
```

The account digest is SHA-256 of the exact Bitwarden account identifier, not the
email or a password. Obtain that identifier through the authorized Bitwarden MCP
workflow; never supply a password, vault key or private key to this command.
The active metadata path must be the actual intended verifier enrollment path,
not an arbitrary absent path. The command's `pending/offer.bin` output is public
transfer data with personal display labels, saved mode 0600 beside the protected
bundle. No encrypted identity is exported in that file. An export failure retains
the pending directory rather than replacing it on retry.

Preparation is not yet a complete setup workflow: the desktop activation command
and live confirmation checks remain required. A separate October 26
host check successfully exercised the real paired Pixel/BlueZ selection using a
disposable synthetic account binding; its private pending files were removed
after verifying their modes. The phone was not enrolled by that check. Do not treat
successful preparation as proof of phone enrollment or restart-persistent unlock.

On the phone, **Set up vault unlock** opens an explicit setup screen. Import the
computer's public `offer.bin`, export the phone record, and use the root-only
`syauth review-vault-enrollment RESPONSE --pending PENDING --peer PEER` command on
the computer (with `--bonds-file` if not using the default). This checks the
protected original offer and current confirmed bond before printing anything.
It is read-only and does not establish consent. Compare every group of the
full SHA-256 fingerprint on both screens before checking the comparison box and
confirming. The app never asks for a Bitwarden password. A file import, a successful
export or matching account labels alone does not establish consent.

Closing or recreating setup discards the in-memory draft; repeat the exchange
with the new phone record if that happens. Do not use a previously exported record
after discarding its draft. A commit failure can leave inactive storage and needs
explicit recovery inspection, not repeated blind retries. The phone's success
message means its enrollment was saved, not that desktop activation or vault
unlock succeeded. On October 26, the actual Pixel import/export and protected
desktop review matched full fingerprints using a disposable account binding.
The confirmation button remained disabled without comparison; cancelling returned
to the paired home screen and left no enrollment metadata. Test files were removed.
Live UI-driven installation remains to be verified.

Host verification on October 23 used disposable synthetic text, not an identity
or vault key. `systemd-creds encrypt --with-key=host --name=syauth-vault-test`
fed two successive transient root services with `LoadCredentialEncrypted=` and
`KeyringMode=private`. Both services received the expected value; the runtime
file was UID 0, mode 0400, with one link. Loading that same encrypted source under
a different credential name failed before executing the service, with
`243/CREDENTIALS` and an embedded-name mismatch. The synthetic encrypted file
and temporary directory were deleted after the checks.

Systemd warned that `/var/lib/systemd/credential.secret` is not on encrypted
media. This confirms the host-key exposure limitation above; it is not a TPM
substitute. These checks prove systemd delivery across fresh service starts,
not machine reboot, enrolled TLS restoration, or live phone unlock. No running
syauth service configuration was changed by this probe.

Use Rustls TLS 1.3 with the AWS-LC provider, restricted to X25519MLKEM768 and
TLS_CHACHA20_POLY1305_SHA256. TLS authenticates the transcript and record sequence;
do not implement a second hybrid combiner or derive encryption from signatures.
Require mutual certificate authentication to explicitly enrolled trust anchors.
Never load public Web PKI roots or accept an arbitrary self-signed certificate.
No TLS 1.2, classical-only fallback, session resumption, tickets, or early data.
ALPN is `syauth-vault/1`. Check negotiation before application data is accepted.
TLS connection success is not biometric approval and must not authorize unlock.

TLS identity provisioning must bind both certificate identities to the existing
explicitly confirmed peer identities. A transport identity does not replace the
hardware-protected vault key. Enrollment and key custody are S-022 acceptance
gates; the channel configuration alone is not a usable unlock implementation.

## Transport contract

TLS operates on an ordered byte stream carried over BLE, not an Internet socket.
Retain desktop-peripheral/phone-central roles and authenticated BLE pairing.
The BLE adapter must bound reassembly memory, reject reordered/duplicate fragments,
and discard an entire connection on timeout or disconnect. Pin characteristic
UUIDs and fragment fields before wiring the adapter; do not reuse a PAM payload
parser for TLS bytes. TLS handshake records are public until its encryption keys
are established; application secrets are never sent before authentication.

The shared connection accepts at most 16 KiB per transport call and 64 KiB total
in each direction per transaction. An empty receive denotes disconnection.
Malformed input, exhausted budgets and cancellation permanently close the
connection; retry requires a new handshake. The wrapper wipes its own buffered
plaintext on closure, not every copy internal to TLS or the JVM. Adapters must
also enforce the operation deadline and discard queued fragments on closure.

### BLE packet contract

The existing per-bond service retains its PAM characteristics. S-022 adds
desktop-to-phone notify `d433ae60-2d71-4a89-b060-b5b5e355a201` and phone-to-desktop
write-with-response `d433ae60-2d71-4a89-b060-b5b5e355a202`. No vault bytes enter
the PAM characteristics. Negotiate ATT MTU 64 or greater before enabling this
channel; each attribute value is at most `min(MTU - 3, 512)` bytes.

BlueZ 5.87 omits `type` from local WriteValue callback options; bluer 0.17.4
represents that absence as `Command`. Do not require `Request` in that metadata
or infer the radio opcode from its default. Explicit Reliable metadata and
prepare-authorization are rejected; the characteristic still advertises only
write-with-response and Android uses WRITE_TYPE_DEFAULT. Transport metadata is
not authentication: enrolled-link checks and mutual TLS remain mandatory before
any biometric request or secret response.

Each value is version (1 byte, value 1), kind (1), a fresh random nonzero
transaction token (16), and sequence (4, big-endian), followed by payload.
The header is 22 bytes. OPEN kind 0 has sequence 0 and no payload; it is sent
only by the desktop after a local authorized request. DATA kind 1 carries
nonempty TLS bytes. CANCEL kind 2 has no payload. Each direction has a separate
DATA sequence starting at 0; CANCEL uses the next sequence in that direction.
Reject wrong token, duplicate, missing/reordered sequence, unknown version/kind,
oversized value, or more than 4096 DATA packets / 64 KiB TLS bytes per direction.
Do not replace an active transaction in response to a second OPEN.

Fragments are untrusted routing data, not a second authentication protocol:
TLS supplies transcript and record authentication. OPEN never prompts for
biometrics or releases secrets; only a complete mutually authenticated request
matching local enrollment may do so. A forged CANCEL can cause denial of service,
not approval. BLE delivery must still require the enrolled bonded link. The
60-second transaction deadline starts at OPEN and is not extended by fragments.
Disconnect, timeout, cancel and any parse error destroy the stream and TLS state.

The Android `PersistentGattClient` now provides this transport API without a
second GATT connection: attach an enrolled `VaultGattListener`, then submit
native-generated packets with `writeVaultPackets`. The shared operation queue
serializes PAM writes, MTU negotiation and CCCD writes with vault packets. It
allows at most 512 outstanding operations and gives each a five-second timeout.
A failure closes the queue, cancels the listener immediately and reconnects;
stale connection callbacks and expired timer generations cannot advance it.
Readiness is emitted only after MTU >= 64 and vault CCCD acknowledgement.
On each subscription, Android first writes and awaits the disabled CCCD value,
then writes and awaits the enabled value. This applies to both PAM and vault
notifications: a bonded BlueZ peer can retain the enabled CCCD across disconnect
while its acquired notification socket is closed. Repeating only the enabled
write can report success without a new `AcquireNotify`. Reset failure or timeout
uses the existing queue cancellation/reconnect path; it never marks vault ready.
See the October 27 reconnect evidence in
`../specs/bugs/BUG-2026-10-26-vault-unavailable.md`.
Without an attached enrolled coordinator, the vault channel stays disabled.
The coordinator and desktop characteristic handler are still S-022 integration
work; this API does not by itself enable persistent unlock.

The desktop `syauth-transport::vault_gatt` endpoint now constructs the two
characteristics with acknowledged, authenticated-encrypted writes. Its ingress
queue is bounded to 512 packets, peer checks time out after two seconds, and
connection-generation changes reject a peer check that finishes after invalidation.
Admission rejects unavailable or busy endpoints and discards old queued packets.
The reservation now provides epoch-bound packet send/receive, a fixed 60-second
deadline starting at admission, and the negotiated value limit. It is not an
authenticated TLS session. Failed or cancelled I/O permanently closes that
transaction; retries require a new reservation and a fresh TLS handshake. Idle
receives check link closure every 100 ms. Queue draining at admission is bounded.
The radio writer is the test seam; no TLS or hardware cryptography is mocked.
`VaultTransaction::exchange` now constructs a fresh server TLS session, generates
a fresh routing token, sends the canonical request only after mutual
authentication, and releases only the response payload matching that request and
binding. It consumes the reservation, owns wiping request/response buffers, and
attempts cancellation on protocol failure within the existing deadline. The
caller supplies the TLS configuration pinned to its enrolled phone identity.
Actual hybrid TLS and BLE framing run in synthetic radio-boundary tests, including
wrap/unwrap, wrong account/request, denial, replay and malformed handshake cases.
Registration with the running daemon, enrollment provisioning and live BLE
verification remain open. This adapter does not authorize local callers itself.

## Application contract

### Local verifier IPC contract (S-022)

Use a separate Unix socket from PAM RPC; never log request/response objects.
One request per connection: `SYVLOC01` (8 bytes), operation (1 byte: wrap=1,
unwrap=2), account SHA-256 (32 bytes), payload size (2-byte big-endian), payload.
Wrap payloads are exactly 32/64 bytes; unwrap payloads are exactly 60/92 bytes.
Reject the header before allocating/reading a payload with any other size.
The verifier obtains UID from kernel peer credentials and builds host/enrollment
binding and request ID itself from trusted metadata plus fresh randomness.
Client bytes cannot choose those fields. There is no root-UID exception to the
selected enrollment's exact UID match.

Response: `SYVRES01` (8 bytes), status (1 byte: success=0, denied=1,
unavailable=2), payload size (2-byte big-endian), payload. Success carries only
32/64/60/92 bytes; failures carry no payload. The client must additionally check
the success size for its requested operation. All payload buffers are wiping
owners, with no Debug/serialization logging surface. Headers and transfer sizes
are public metadata; never include backend diagnostics in protocol errors.
The caller keeps its write half open while awaiting a reply. Any additional byte
or connection closure cancels the pending operation. `VaultService` now enforces
this contract on an owned Unix socket, including the three-second response-write
deadline. Cancellation is polled before a ready authenticated response and returns
no payload. Transport cleanup attempts a CANCEL frame for at most 250 ms, never
beyond the original transaction deadline; radio delivery is not guaranteed.
`VaultService::serve_listener` caps handlers at eight and closes excess accepted
connections. Its monotonic `revoke()` cancels current work and rejects subsequent
requests on that instance. Stopping the listener revokes the instance; normal
revocation drains workers, while abrupt task termination may skip radio cleanup.
This is not durable revocation: enrollment removal must be persisted separately.

`VaultGatt::retire()` permanently disables a registration, invalidating its
transactions and rejecting later packets even if a delayed notification callback
marks the connection active again. Registration owners must call it before
replacement/removal; dropping the final owner also retires it. This does not
recall bytes already submitted to the radio or persist enrollment revocation.
The live daemon registration/removal wiring remains an S-022 acceptance gate.

`VaultSocket` requires root and root-owned, non-writable ancestors. It assigns
the socket to the enrolled UID with mode 0600, refuses existing entries and
removes only its own device/inode on exit. Do not reuse `/run/syauth/auth.sock`
or loosen the PAM directory's permissions. The vault socket needs a separate
root-controlled directory that the enrolled user can traverse. The native client
must verify root peer credentials before sending material. Daemon registration,
durable enrollment and live integration remain S-022 gates.

### Canonical application records (S-022)

All integers are unsigned big-endian. The authenticated associated data for
the hardware AES blob is exactly `SYVBND01` (8 ASCII bytes), local UID (4),
SHA-256 of the Bitwarden account identifier (32), enrolled host identity (32),
and random enrollment identifier (32): 108 bytes. No variable-length strings,
delimiter concatenation or JSON reserialization is permitted in this binding.
The desktop verifier obtains UID from the socket credentials and checks the
host/enrollment against its root-owned configuration. The phone checks the
same binding against the explicitly enrolled peer before prompting.

One encrypted TLS application record contains `SYVMSG01` (8), kind (1), fresh
request identifier (32), the binding (108), payload length (2), then payload.
Kinds are wrap request (1), unwrap request (2), wrapped response (3), unwrapped
response (4), and rejection (5). Key payloads are exactly 32 or 64 bytes.
Blob payloads are a 12-byte nonce followed by the AES-GCM ciphertext and 16-byte
tag (60 or 92 bytes total). Rejections have no payload. Reject unknown kinds,
trailing data, length mismatches and an all-zero request/enrollment identifier.
Responses must match the request identifier, binding, and expected response
kind. A response is consumed at most once within its originating TLS session.
The request identifier is not part of the stored blob binding, allowing the
same encrypted enrollment to be opened by later independently approved requests.

One fresh session per enrollment/unlock. Bind operation, account identifier,
host identity, enrollment identifier, and unpredictable request identifier to
the encrypted request and response. Bind stored ciphertext to the same account,
host and enrollment via authenticated associated data. Authorize the local UID
using operating-system peer credentials, never a UID supplied in a message.
Reject responses for any other request or connection. Cancel, timeout, revocation
and Bluetooth disconnect wipe transient material and release nothing.

Persist only encrypted vault material. Android Keystore AES-256-GCM operations
must require fresh strong biometrics via a CryptoObject; verify hardware security
level. Software ML-KEM session keys do not imply software custody of the persistent
AES key. No master password is stored or transmitted. Preserve password recovery.

## Android approval coordination verification

The user approved a separate encrypted phone TLS identity store (DEV-007).
`VaultTlsStorage` stores only AES-GCM ciphertext and a nonce, using a separate
StrongBox key under `syauth.tls.*`. Its wrapping key does not require biometrics;
the existing `syauth.vault.*` key still does. Callers must use the no-backup
directory and bind the complete public enrollment as associated data. There is
no automatic replacement of a missing key or conflicting file. Plaintext input
and decrypted callback buffers are wiped even when the operation fails.
The updated APK was installed with `adb install -r` on the Pixel 7a (API 36).
`VaultTlsStorageTest` passed on StrongBox: reopened ciphertext storage, policy
verification, wrong-associated-data rejection, tampering rejection, no overwrite,
and wiping after consumer failure. The four-prompt biometric roundtrip also passed,
as did all four `VaultHardwareCapabilityTest` checks. Only disposable test data was
used. This is hardware storage evidence, not deployed service attachment or a
live-Bluetooth Bitwarden unlock.

`make -f tests/vault-host.mk android-vault-host-test` builds the actual host Rust library and runs the
Kotlin coordinator through native hybrid TLS using a loopback fixture. Supply
`JAVA_HOME` and `ANDROID_HOME` for the installed JDK/SDK. The target forces a
fresh test execution so opting into native tests cannot reuse a skipped result.
Only disposable fixture data is exchanged; this is not a Bluetooth radio test.

The coordinator validates the exact enrolled binding before offering a prompt,
limits each transaction to 60 seconds, and cancels pending approval on disconnect.
The non-exported approval activity receives a single-use token, not request data
or key material. A hardware CryptoObject authorizes wrapping/unwrapping; completion
wipes the request copy and closes the activity. "Approval sent" means the encrypted
response was queued, not that the desktop has unlocked. Notification cancellation,
stale-token rejection and missing-key rejection have JVM coverage.

`VaultEnrollment` now defines bounded public Android enrollment metadata. Its
local binary format is `SYVENR01`, four length-prefixed byte fields (canonical
binding, confirmed phone public identity, host certificate, phone certificate),
then four modified-UTF strings (canonical Bluetooth address, hardware key alias,
host label, account label). Labels are bounded printable ASCII. Certificate
parsing and key matching remain enforced by the native TLS constructor, not by
successful metadata decoding. The record contains no private key or vault data.

`confirmationFingerprint()` is the lowercase 64-hex-character SHA-256 of the
complete `SYVENR01` encoded public record, including both certificate pins, the
canonical binding, phone identity, address, alias and labels. Compare the full
value on independently trusted desktop and phone displays; a fingerprint carried
beside an untrusted record authenticates nothing. Computing or matching this value
does not grant consent or call the installer. The confirmation UI and desktop
exchange are still required. An independent Node test vector and every accepted
single-byte mutation of the fixture pin the digest coverage.

The desktop can inspect that same public record without enrolling it:

```sh
cargo run -p syauth-cli -- inspect-vault-enrollment /path/to/public-enrollment.bin
```

When inspecting a response to a saved original offer, require an exact match:

```sh
cargo run -p syauth-cli -- inspect-vault-enrollment /path/to/public-enrollment.bin --offer /path/to/original-host-offer.bin
```

With `--offer`, every original field must match byte-for-byte before any labels
or digest are printed. Only the newly added phone TLS certificate is excluded
from the offer comparison; it is included in the final confirmation fingerprint.
The saved offer must itself come from trusted pending host state. This read-only
comparison does not validate certificate DER or establish human consent.

This source-built command displays printable host/account labels, the desktop
Bluetooth address as seen by the phone, and the complete SHA-256 fingerprint.
It does not print certificates, create keys, write configuration, or change the
running service. It rejects symlinks, special files, oversized/truncated records
and noncanonical fields. Use only the public record, never a private key or vault
export. A valid result establishes format compatibility, not certificate validity,
account ownership or user consent. The phone export/confirmation UI and root-side
commit remain unimplemented; this command alone cannot finish setup.

`VaultEnrollmentStore` uses AtomicFile and must be constructed with the app's
`noBackupFilesDir`. It accepts a write only after the caller's explicit enrollment
confirmation, refuses existing/partial files, bounds reads to 16 KiB and rejects
records that do not match the currently confirmed phone identity and peer address.
Corruption fails closed; it never silently enrolls a replacement. The TLS handoff
consumes and wipes the caller's private-key array on success and failure.

Both `MainActivity` and the restarted companion service now create `VaultRuntime`
through their managed Bluetooth client. The runtime loads the current bond from
`filesDir` and the public enrollment from `noBackupFilesDir`, requires exact peer
and phone-public-key matches, and uses `syauth.tls.<vault-alias-suffix>` with the
complete encoded enrollment as TLS-storage associated data. No enrollment or key
is generated implicitly. Missing/invalid metadata leaves the vault channel disabled
while the existing PAM connection continues. A missing TLS key fails when opening
the TLS session, without a biometric prompt or plaintext response.

The coordinator rereads enrollment state on packet handling, before prompting and
before sending a response. Removal/replacement causes rejection; stopping the
managed client closes its coordinator, and restarting creates a new one. These
checks cannot recall bytes already queued to the radio. A silent file change while
the user is viewing a prompt is observed on the next request/response or the fixed
transaction timeout, not via a filesystem watcher.

Enrollment provisioning, deployed runtime verification and restart/recovery gates
remain open. Host runtime/native-TLS tests do not prove live Bluetooth unlock.

On October 26, the Android sources at `d8811c2` were rebuilt with Java 21 and
the native TLS tests enabled: 158 host tests passed with no failures or skips.
Both APKs were installed on the Pixel 7a using `adb install -r`, without clearing
app data. The app APK SHA-256 was
`846f27a5408ab10dd0153dd284dfc814700fca80ec3f0fa21d0ccbe5be4731b4`.
After opening MainActivity, Android reported SyauthCompanionService running with
`isForeground=true` and `startRequested=true`. This verifies installation and
service startup, not authenticated vault enrollment or a live vault exchange.
Bitwarden desktop settings and acceptance steps will be performed manually by
the user with guidance; vault operations remain restricted to Bitwarden MCP.

A subsequent live PAM request completed successfully over Bluetooth, with the
verifier reporting `outcome=ok` and pamtester reporting successful authentication.
An earlier request failed on a stale notification writer (`Broken pipe`); the
daemon rebuilt GATT, and the phone resubscribed before the successful retry.
No password was entered into either failed request's fallback. This verifies the
existing PAM path after the app update, not the separate persistent vault path.

The verifier was subsequently rebuilt in release mode from source `42b2920`
and installed at `/usr/local/libexec/syauth-presenced`. Its SHA-256 is
`a1b3d2b07ed4388d630d88e1dc1dee98d707250a64095ecb8a9fe3e62cacdd92`.
After restart, the system service was active with a root-owned 0755 binary,
0700 PAM runtime directory and 0600 root-owned socket; BlueZ accepted its GATT
registration. The service unit and PAM configuration were unchanged. No vault
enrollment/credential flags were enabled. The previous binary is retained at
`/usr/local/libexec/syauth-rollback.Ug2i8cPA/syauth-presenced` for rollback.
Subsequent PAM tests with this deployed verifier returned successful authentication
and the daemon recorded `outcome=ok`. This verifies the existing PAM channel, not
the still-unprovisioned persistent vault channel.

The October 26 deployment was then updated to source `9163e6b`, including
confirmed enrollment commands and validated vault runtime-directory preparation.
Installed verifier SHA-256:
`65107d47e3006dd9cfc82f6c041461a3a6ed4eb70719982b3f8a05d2b16d7f30`.
Installed `/usr/local/bin/syauth` SHA-256:
`56003f7e876494c5b8e566d33ff464edcd9e7e5aa506a2acac2edf3d92c576e5`.
Both are root-owned mode 0755. The prior verifier and CLI are retained in
`/usr/local/libexec/syauth-rollback.Yd1I9Fkj/`. The service restarted successfully,
BlueZ accepted GATT registration, and `/run/syauth` remained root-owned 0700 with
a root-owned 0600 PAM socket. No vault flags, credential drop-in or PAM settings
were enabled/changed. This startup check does not replace a live approval test
or establish persistent vault unlock; confirmed phone enrollment was absent at
that deployment checkpoint.

Subsequently, the user compared the full real enrollment fingerprint and
confirmed saving it on the phone. The phone displayed its enrollment-saved
message and desktop interactive confirmation exited successfully. Confirmed
metadata and encrypted identity were published under `/var/lib/syauth/vault-confirmed`
(root-owned 0700 directory, 0600 files). The reviewed optional template was
installed as `syauth-presenced.service.d/50-vault.conf` and the service restarted.
Its log reported `vault listener started`; `/run/syauth` remained root-owned
0700, `/run/syauth-vault` was root-owned 0755, and `1000.sock` was UID-1000-owned
0600. This establishes real enrollment and startup, not a successful vault
exchange or reboot-persistent Bitwarden unlock. Remove only this optional
drop-in and reload/restart the base service to roll back activation; retain the
confirmed enrollment and keys for deliberate recovery.

Local TLS identity generation now uses rcgen/AWS-LC Ed25519 with rcgen's zeroize
feature and wiping owners. The mobile `VaultIdentity` handle exposes its public
certificate and allows a single private-key transfer for encrypted storage.
It does not save an identity, enroll a peer, or authorize a vault operation.
The recipient must wipe the returned array; generated FFI/JVM copies are not
claimed to be universally erased. See the October 26 identity threat review.

`VaultEnrollmentInstaller.installConfirmed` now assembles the phone-side storage
commit. Its caller must first obtain explicit confirmation of authenticated pins
and the complete binding; invoking the method is not consent. It checks the current
bond, rejects existing or partial metadata/TLS storage, validates the certificate
and private key through native TLS, creates the hardware vault key, encrypts and
reopens the TLS identity, checks the bond again, then writes public metadata last.
Every supplied private-key buffer is wiped, including rejected inputs. Partial
failures can leave orphaned keys/ciphertext requiring explicit recovery; they do
not silently replace existing state or activate an enrollment without metadata.
The current runtime still revalidates the bond before releasing responses.

`VaultEnrollmentDraft` now owns the ephemeral native phone TLS identity while
preparing the public record. It writes no files or hardware keys. Export returns
only a defensive copy of public metadata. Its owner must close it when cancelled
or destroyed. `commitAfterComparison` requires the exact full record fingerprint,
consumes the draft even on mismatch/failure, invokes the existing installer, wipes
the transferred key and closes the native handle. A failed attempt requires a new
draft, not reuse of the old identity. This API does not implement a trusted UI
comparison: callers must obtain explicit confirmation on both devices first.

Host tests and isolated Pixel tests cover absent/changed bonds, invalid identity,
existing TLS-file preservation, valid commit/reload, duplicate rejection and key
buffer wiping. The user-facing confirmation exchange, root provisioning, durable
revocation and live Bitwarden acceptance are not supplied by this installer API.

## References

- https://docs.rs/rustls/0.23.46/rustls/crypto/aws_lc_rs/kx_group/static.X25519MLKEM768.html
- https://github.com/rustls/rustls/releases/tag/v%2F0.23.46
- https://csrc.nist.gov/pubs/fips/203/final
- https://developer.android.com/privacy-and-security/keystore

Ed25519 authentication remains classical; this is not a claim of complete
post-quantum authentication or protection from compromised endpoints.
