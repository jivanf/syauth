package com.sy.syauth.android.vault

import android.content.Context
import com.sy.syauth.android.bond.loadPersistedBond

/** Commits explicitly confirmed enrollment; never establishes consent by itself. */
class VaultEnrollmentInstaller(private val context: Context) {
    /** Consumes the transport key. Interrupted setup stays inactive and needs explicit recovery. */
    fun installConfirmed(enrollment: VaultEnrollment, privateKey: ByteArray) {
        try {
            synchronized(lock) {
                require(privateKey.size in 1..MAX_KEY_BYTES) { "Invalid TLS identity length" }
                val identity = matchingIdentity(enrollment)
                val records = VaultEnrollmentStore(context.noBackupFilesDir)
                records.requireAbsent()
                enrollment.validateIdentity(privateKey.copyOf())
                val storage = VaultTlsStorage(context.noBackupFilesDir)
                val encoded = enrollment.encode()
                storage.requireAbsent(enrollment.tlsKeyAlias, encoded)
                VaultKeyStore().create(enrollment.keyAlias)
                storage.save(enrollment.tlsKeyAlias, encoded, privateKey)
                storage.withIdentity(enrollment.tlsKeyAlias, encoded) { enrollment.validateIdentity(it.copyOf()) }
                matchingIdentity(enrollment)
                records.saveConfirmed(enrollment, enrollment.peerId, identity)
            }
        } finally { privateKey.fill(0) }
    }

    private fun matchingIdentity(enrollment: VaultEnrollment): ByteArray {
        val bond = checkNotNull(runCatching { loadPersistedBond(context.filesDir) }.getOrNull()) { "Confirmed phone bond unavailable" }
        try {
            require(enrollment.matchesBond(bond.peerId, bond.phonePubkey)) { "Enrollment does not match current bond" }
            return bond.phonePubkey.copyOf()
        } finally { bond.bondKey.fill(0) }
    }

    private companion object {
        val lock = Any()
        const val MAX_KEY_BYTES = 4096
    }
}
