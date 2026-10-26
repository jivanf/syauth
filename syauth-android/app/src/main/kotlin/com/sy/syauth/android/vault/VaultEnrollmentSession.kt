package com.sy.syauth.android.vault

import android.content.Context

/** Owns one UI draft. Exporting public data is not consent to install keys. */
class VaultEnrollmentSession(private var draft: VaultEnrollmentDraft?) : AutoCloseable {
    private val record = checkNotNull(draft).publicRecord()
    private val enrollment = VaultEnrollment.decode(record)
    val fingerprint: String = enrollment.confirmationFingerprint()
    val hostName: String = enrollment.hostName
    val accountName: String = enrollment.accountName
    private var exported = false

    @Synchronized fun publicRecord(): ByteArray {
        checkNotNull(draft) { "Enrollment session closed" }
        return record.copyOf()
    }

    /** Call only after the document provider has successfully closed the exported record. */
    @Synchronized fun markExported(bytes: ByteArray) {
        checkNotNull(draft) { "Enrollment session closed" }
        require(bytes.contentEquals(record))
        exported = true
    }

    @Synchronized fun commitCompared(context: Context, compared: Boolean) {
        check(exported && compared) { "Export and explicit fingerprint comparison required" }
        val pending = checkNotNull(draft) { "Enrollment session closed" }
        draft = null
        pending.use { it.commitAfterComparison(context, fingerprint) }
    }

    @Synchronized override fun close() {
        val pending = draft
        draft = null
        pending?.close()
    }
}
