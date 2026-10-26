# Vault identity handoff audit

## Boundary

UniFFI 0.32.2 generates `VaultIdentity` constructor, certificate accessor, one-use
private-key accessor and handle destruction. No handwritten unsafe block, pointer
arithmetic, JNI reference, callback or new allocator contract is introduced.
The generated Arc handle owns a mutex-protected optional wiping byte buffer.
Public certificate copies are nonsecret. Private-key extraction takes the option
under the lock, so only one caller receives a buffer; poisoned locks reject access.
Dropping the last unconsumed handle drops the wiping owner. A consumed Vec transfers
to UniFFI serialization and then a caller-owned Kotlin ByteArray. The receiver must
encrypt and wipe that array; serializing it is not hardware-backed key custody.

## Checklist and limitations

Pointer validity, alignment, aliasing, allocator pairing, ABI layout and panic
containment remain generated UniFFI responsibilities under the existing pinned
toolchain audit. No raw pointer escapes this API. Bytes use length-delimited owned
buffers, not C strings. Concurrent access is serialized; there is no global handle
or retained JNI environment. Errors contain only the existing opaque failure text.
No Debug implementation exposes the new handle or its key. rcgen's serialized
key is explicitly wrapped in Zeroizing; AWS-LC owns internal signer state.

Generated serialization/JVM temporary copies are not proved wiped. This is a
documented limitation, not a claim that all process-memory remnants are erased.
Endpoint compromise can recover the transport identity under approved DEV-007;
it does not replace the vault key's fresh hardware biometric gate.

## Mechanical checks

Rust tests cover one-use and concurrent extraction, fresh identities and a real
hybrid mutual TLS handshake. Android instrumentation exercises the generated
constructor/accessors, encrypted StrongBox persistence and native session creation.
Results are recorded in the S-022 journey after execution. AAR/Kotlin bindings must
be regenerated together. cbindgen is not this boundary's generator. Miri/ASan have
not established memory-erasure or AWS-LC/JVM internals for this change; do not claim
they have. Explicit enrollment and recovery remain open S-022 acceptance gates.
