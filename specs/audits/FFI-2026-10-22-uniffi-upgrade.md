# FFI audit: approved UniFFI upgrade (DEV-005)

## Scope

UniFFI runtime, UDL scaffolding generator, generated Kotlin/JNA bindings, all
four Android ABI libraries, and the packaged companion app. The UDL surface
and per-use biometric policy are unchanged. No handwritten unsafe code, PAM
exports, JNI methods, or C headers were added or modified.

| Boundary | Ownership and error handling |
| --- | --- |
| Six UDL functions, Kotlin to Rust | Generated length-bearing RustBuffer transfers; returned records, strings and byte arrays are decoded and freed by matching generated bindings. |
| FrameSigner callback, Rust to Kotlin | Generated callback handle; the Rust trait remains Send + Sync. Synthetic device test checks invocation, input bytes and returned response buffer. No real signing key crosses this boundary. |
| UniFFI allocation/free and status exports | Runtime and generator are both pinned to 0.32.2. UniFFI `rust_call` catches unwinding panics and returns error status; generated bindings translate typed errors. |

Safe generated wrappers are used rather than new manual pointer manipulation.
This is an integration review, not a fresh audit of every unsafe block in UniFFI
or JNA. Device smoke tests do not prove absence of memory-safety defects.

## Findings

- F-001 (resolved): upgrading UniFFI alone still depended on archived
  `basic-toml`. Apply the merged Askama parser replacement to the checksummed
  published crate. See `vendor/README.md` for provenance and removal criteria.
- F-002 (open): released `secret-service` 5.2.0 still depends on zbus 5 and the
  three archived crates covered by RUSTSEC-2026-0370, -0371 and -0372. The
  [upstream zbus 6 port](https://github.com/hwchen/secret-service-rs/pull/122)
  is unmerged at this checkpoint. Do not suppress these findings or claim
  `make lint` passes. Reviewing, testing and maintaining that port is separate
  from the binding update; it has not been deployed.
- F-003 (rejected alternative): `dbus-secret-service` 4.1.0 uses `fastrand::Rng`
  in `session.rs` for DH private-key generation and IV generation. It was
  inspected but not adopted. Existing DH-encrypted keyring access is retained.

## Mechanical checks

- `cargo test -p syauth-mobile --all-features`: 31 passed.
- `cargo +nightly miri test -p syauth-mobile --lib`: 31 passed, using
  nightly 1.101.0 (2026-10-22). This exercises Rust tests under the interpreter,
  not Android/JNA execution; it complements the real-device ABI tests.
- `make test`: 440 passed, zero failed, eight ignored. Hardware-gated skips
  are not evidence of BLE or biometric end-to-end success.
- Real Secret Service synthetic roundtrip/replace/remove: one passed; the test
  verified that its synthetic item was removed afterward.
- Full four-ABI release AAR and matching Kotlin generation: passed.
- Android debug APK, instrumentation APK and JVM unit tests: passed.
- Pixel 7a / API 36: both APKs installed with `-r`; four native-binding tests
  and two StrongBox capability tests passed. No bond data was cleared.
- `make lint`: clippy and formatting passed; license, source and duplicate
  dependency policies passed. Advisory gate fails on exactly the three
  maintenance advisories in F-002. No ignored advisories were added.

The source change does not enable S-022 persistent vault unlock. PAM export checks,
cbindgen/header drift and JNI-local-reference checks are not applicable to
this unchanged generated JNA interface. No sanitizer-clean claim is made.

## Reproduction

```sh
cargo test -p syauth-mobile --all-features
make test
make lint
NDK_HOME=/opt/android-sdk/ndk/26.3.11579264 bash scripts/build_aar.sh
cd syauth-android
JAVA_HOME=/usr/lib/jvm/java-21-openjdk ./gradlew :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest
```

Install both generated APKs with `adb -s <device> install -r` (never uninstall
the companion or clear its data to address a build problem). Run only
`NativeBindingSmokeTest` and `VaultHardwareCapabilityTest` for this checkpoint;
they use synthetic data and disposable test key aliases, not the enrolled bond.
The hardware tests clean up their own test keys. Neither suite demonstrates
successful biometric vault release or restart-persistent Bitwarden unlock.
