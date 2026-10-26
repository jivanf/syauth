package com.sy.syauth.android.vault

import android.util.AtomicFile
import java.io.File

/** Public metadata only. Production callers must supply Context.noBackupFilesDir. */
class VaultEnrollmentStore(directory: File) {
    private val file = AtomicFile(File(directory, FILE_NAME))

    /** Refuse committed, backup or interrupted metadata before creating any keys. */
    fun requireAbsent() = synchronized(lock) {
        check(listOf("", ".bak", ".new").none { File(file.baseFile.path + it).exists() }) { "Explicit enrollment removal required" }
    }

    fun load(peerId: String, phoneIdentity: ByteArray): VaultEnrollment? = synchronized(lock) {
        if (!file.baseFile.exists() && !File(file.baseFile.path + ".bak").exists()) return@synchronized null
        val encoded = file.openRead().use { input ->
            val buffer = ByteArray(MAX_RECORD_BYTES + 1)
            var length = 0
            while (length < buffer.size) {
                val count = input.read(buffer, length, buffer.size - length)
                if (count < 0) break
                length += count
            }
            require(length <= MAX_RECORD_BYTES)
            buffer.copyOf(length)
        }
        VaultEnrollment.decode(encoded).also { require(it.matchesBond(peerId, phoneIdentity)) }
    }

    /** Call only after explicit confirmation of the full enrollment exchange. */
    fun saveConfirmed(enrollment: VaultEnrollment, peerId: String, phoneIdentity: ByteArray) = synchronized(lock) {
        require(enrollment.matchesBond(peerId, phoneIdentity))
        requireAbsent()
        val output = file.startWrite()
        try {
            output.write(enrollment.encode())
            file.finishWrite(output)
        } catch (failure: Exception) {
            file.failWrite(output)
            throw failure
        }
    }

    private companion object {
        val lock = Any()
        const val FILE_NAME = "vault-enrollment.bin"
        const val MAX_RECORD_BYTES = 16384
    }
}
