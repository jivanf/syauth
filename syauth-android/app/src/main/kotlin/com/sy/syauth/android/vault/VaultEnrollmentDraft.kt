package com.sy.syauth.android.vault

import android.content.Context
import uniffi.syauth_mobile.VaultIdentity

/** In-memory enrollment proposal. Its owner must close it on cancellation or destruction. */
class VaultEnrollmentDraft private constructor(
    private val enrollment: VaultEnrollment,
    private var identity: VaultIdentity?,
) : AutoCloseable {
    /** Only public metadata is exportable; never serializes the pending private key. */
    @Synchronized fun publicRecord(): ByteArray {
        checkNotNull(identity) { "Enrollment draft is closed" }
        return enrollment.encode()
    }

    /** Caller must first obtain explicit comparison on both trusted displays; a string is not consent. */
    @Synchronized fun commitAfterComparison(context: Context, fingerprint: String) {
        val pending = checkNotNull(identity) { "Enrollment draft is closed" }
        identity = null
        pending.use {
            require(fingerprint == enrollment.confirmationFingerprint()) { "Enrollment comparison mismatch" }
            val key = pending.takePrivateKey()
            try { VaultEnrollmentInstaller(context).installConfirmed(enrollment, key) }
            finally { key.fill(0) }
        }
    }

    /** Idempotently discard the native key; process death does not create an enrollment. */
    @Synchronized override fun close() {
        val pending = identity
        identity = null
        pending?.close()
    }

    companion object {
        /** Generate only an ephemeral TLS identity; no Keystore or disk writes occur. */
        fun create(binding: ByteArray, phoneIdentity: ByteArray, hostCertificate: ByteArray,
            peerId: String, keyAlias: String, hostName: String, accountName: String): VaultEnrollmentDraft {
            val identity = VaultIdentity()
            try {
                val enrollment = VaultEnrollment(binding, phoneIdentity, hostCertificate, identity.certificate(),
                    peerId, keyAlias, hostName, accountName)
                return VaultEnrollmentDraft(enrollment, identity)
            } catch (failure: Throwable) { identity.close(); throw failure }
        }
    }
}
