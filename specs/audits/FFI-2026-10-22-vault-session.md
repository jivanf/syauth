# FFI audit: S-022 vault session

## Scope and ownership

The new `VaultSession` UDL object, `VaultRequest` record, generated Kotlin/JNA
bindings and four Android native libraries. Existing free functions and the
FrameSigner callback retain their prior audited signatures. No handwritten
unsafe code, JNI calls, PAM symbols or C headers were introduced.

The BLE checkpoint also exports `VaultBleSession`. It owns a `VaultSession`
and a separately locked ordered stream. Every operation checks its non-renewable
60-second deadline. Packet failure/cancellation drops the stream and cancels
the inner TLS session. Lock order is always outer stream then inner session;
no callbacks acquire them in reverse order. `take_outgoing` transfers a list
of owned byte buffers through generated UniFFI list/bytes marshalling.
`cancel` returns only a best-effort routing packet, never a vault response.

| Boundary | Ownership and failure behavior |
| --- | --- |
| Constructor | DER certificates and a transport-only PKCS#8 key arrive in length-bearing owned buffers. Inputs are bounded to 4096 bytes each. Early errors wipe the Rust key buffer; successful transfer uses AWS-LC's zeroizing key loader. Hardware AES keys never cross FFI. |
| Session handle | UniFFI owns reference-counted handles. A mutex serializes operations; poisoning returns failure. No foreign callbacks execute under the mutex. |
| `receive` | TLS bytes enter the bounded shared parser. Only a complete authenticated wrap/unwrap request becomes a `VaultRequest`. The original record is held in a zeroizing buffer for response binding. |
| `respond` | Takes owned transient bytes, zeroizes the Rust input, consumes one pending request, constructs its matching response, and queues encrypted output. No pending request, wrong length, repeated use or cancellation produces a response. |
| `cancel` / destruction | Cancel destroys the connection and pending plaintext. Generated `close`/`destroy` releases the native handle; dropping its state also drops zeroizing buffers. |
| Error/panic status | Matching UniFFI 0.32.2 scaffolding supplies panic/status handling and buffer freeing. Application failures use a fixed opaque error without payload diagnostics. |

This reviews the generated-wrapper integration, not every unsafe block inside
UniFFI, JNA or AWS-LC. There are no new application raw pointers to audit.
The caller must wipe returned Kotlin payload arrays. Copies in JVM/UniFFI/TLS
internals are not covered by a claim of complete memory erasure.

## Findings

- Resolved: UDL `close` collided with the generated Kotlin AutoCloseable method.
  The explicit protocol operation is named `cancel`; generated cleanup retains
  its original meaning. The Android compiler reproduced and verified the fix.
- TLS configuration is mandatory on construction and negotiated hybrid group,
  TLS version, cipher, mutual identity and ALPN are checked before application I/O.
- Application adapters must enforce deadlines, bind received metadata to local
  enrollment before prompting, and cancel on disconnect. This surface alone
  does not implement provisioning, BLE transport or persistent Bitwarden unlock.
- The three previously documented Secret Service maintenance advisories remain
  an open dependency gate; no advisory suppressions were added.

## Mechanical checks

- `make test`: 473 passed, nine ignored; no failures.
- `make lint`: Clippy and formatting pass; the three existing maintenance
  advisories fail the dependency gate. Bans, licenses and sources pass.
- Miri: all twelve canonical protocol tests pass with
  `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test -p syauth-core --test vault_protocol`.
  The initial isolated run stopped at proptest's `getcwd`; the rerun permits
  that test-harness access. All eleven deterministic tests also pass under
  default isolation when filtering out only the property-based test.
- Four-ABI AAR, generated Kotlin, Android APKs and JVM tests pass.
- Pixel 7a/API 36: synthetic TLS interop test and five native ABI smoke tests
  pass. The host peer independently verifies the response and exits successfully.

Focused Rust session tests cover actual mutual TLS, request/response binding,
unsolicited responses, wrong-direction records, cancellation and repeated use.
The shared channel tests additionally cover fragmented handshake, policy downgrade,
peer closure, bounded framing and terminal failures. See the journey checkpoint
for final run results. No ASan/TSan or whole-FFI Miri claim is made: AWS-LC executes
native cryptography and Android/JNA execution is verified separately on device.

## Device reproduction

### DER ownership follow-up

The shared TLS builders now wrap incoming `PrivateKeyDer` in `Zeroizing` before
any fallible verifier/configuration builder step. `rustls-pki-types` provides
explicit Zeroize support but its DER wrapper does not itself implement Drop
wiping. A guarded clone goes directly to `with_single_cert`/`with_client_auth_cert`;
Rustls 0.23.46's AWS-LC `load_private_key` wraps that consumed clone in Zeroizing.
The root metadata loader transfers its wiping backend buffer into this path
without logging it. The empty-root regression exercises the early failure branch;
memory wiping is established by owner/drop-path inspection, not by reading freed
memory in a test. No new handwritten unsafe code or FFI interface was introduced.

`VaultSessionInteropTest` is opt-in and requires the synthetic Rust fixture:

```sh
cargo run -p syauth-mobile --example vault_ffi_peer
adb -s <device> reverse localabstract:syauth-vault-ffi tcp:37263
adb -s <device> shell am instrument -w -e vaultInteropTest true -e class com.sy.syauth.android.VaultSessionInteropTest com.sy.syauth.android.test/androidx.test.runner.AndroidJUnitRunner
adb -s <device> reverse --remove localabstract:syauth-vault-ffi
```

The fixture binds host loopback only, generates disposable identities, and uses
synthetic payloads. Its cleartext bootstrap is test infrastructure, never an
enrollment mechanism. The Android test uses a local Unix socket through ADB;
the application does not acquire Internet permission. The fixture exits after
one verified response. Rebuild native libraries and generated Kotlin together
before building/installing the APK and instrumentation APK.

The updated fixture exercises `VaultBleSession` using 61-byte attribute values,
the minimum allowed negotiated MTU minus ATT overhead. Ten packet tests pass
under Miri. The real Pixel 7a passes the BLE-framed native handshake/response
test plus five existing binding smoke tests. These packets travel through ADB
for this check; no Bluetooth-radio success is claimed. Actual GATT registration,
serialized writes/subscriptions and disconnect callbacks remain S-022 gates.
