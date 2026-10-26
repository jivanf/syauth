package com.sy.syauth.android.vault

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** TLS identity only. Supply Context.noBackupFilesDir, never a vault key or password. */
class VaultTlsStorage(private val directory: File) {
    /** Check for any prior identity before another enrollment component creates keys. */
    fun requireAbsent(alias: String, enrollment: ByteArray) = synchronized(lock) {
        validate(alias, enrollment)
        val file = file(alias)
        check(!keys().containsAlias(alias) && listOf("", ".new", ".bak").none { File(file.baseFile.path + it).exists() }) {
            "TLS identity exists; explicit recovery required"
        }
    }
    /** Fresh enrollment only; consumes and wipes the input even when persistence fails. */
    fun save(alias: String, enrollment: ByteArray, privateKey: ByteArray) {
        try {
            synchronized(lock) {
                require(privateKey.size in 1..MAX_KEY_BYTES)
                requireAbsent(alias, enrollment)
                val file = file(alias)
                val keys = keys()
                val key = create(alias)
                try {
                    val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key); bind(this, alias, enrollment) }
                    check(cipher.iv.size == NONCE_BYTES) { "Unexpected TLS wrapping nonce" }
                    val encoded = MAGIC + cipher.iv + cipher.doFinal(privateKey)
                    val output = file.startWrite()
                    try { output.write(encoded); file.finishWrite(output) }
                    catch (failure: Exception) { file.failWrite(output); throw failure }
                    check(read(file).contentEquals(encoded)) { "TLS identity persistence failed" }
                } catch (failure: Exception) {
                    keys.deleteEntry(alias)
                    throw failure
                }
            }
        } finally { privateKey.fill(0) }
    }

    /** Decrypt only for the supplied operation, then wipe the temporary identity bytes. */
    fun withIdentity(alias: String, enrollment: ByteArray, operation: (ByteArray) -> Unit) = synchronized(lock) {
        validate(alias, enrollment)
        val encoded = read(file(alias))
        require(encoded.size > MAGIC.size + NONCE_BYTES + TAG_BYTES && encoded.copyOfRange(0, MAGIC.size).contentEquals(MAGIC))
        val key = (keys().getKey(alias, null) as? SecretKey ?: error("TLS wrapping key unavailable")).also { verify(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, encoded.copyOfRange(MAGIC.size, MAGIC.size + NONCE_BYTES)))
            bind(this, alias, enrollment)
        }
        val offset = MAGIC.size + NONCE_BYTES
        val privateKey = cipher.doFinal(encoded, offset, encoded.size - offset)
        try { require(privateKey.size in 1..MAX_KEY_BYTES); operation(privateKey) }
        finally { privateKey.fill(0) }
    }

    private fun validate(alias: String, enrollment: ByteArray) {
        require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        require(alias.matches(Regex("syauth\\.tls\\.[A-Za-z0-9._-]{1,128}")))
        require(enrollment.size in 1..MAX_ENROLLMENT_BYTES)
        require(directory.isDirectory)
    }
    private fun file(alias: String) = AtomicFile(File(directory, "$alias.bin"))
    private fun keys() = KeyStore.getInstance(PROVIDER).apply { load(null) }
    private fun bind(cipher: Cipher, alias: String, enrollment: ByteArray) {
        cipher.updateAAD(MAGIC)
        cipher.updateAAD((alias + "\u0000").toByteArray(Charsets.US_ASCII))
        cipher.updateAAD(enrollment)
    }
    private fun read(file: AtomicFile): ByteArray = file.openRead().use { input ->
        val buffer = ByteArray(MAX_KEY_BYTES + MAGIC.size + NONCE_BYTES + TAG_BYTES + 1)
        var count = 0
        while (count < buffer.size) {
            val read = input.read(buffer, count, buffer.size - count)
            if (read < 0) break
            count += read
        }
        require(count < buffer.size) { "Oversized TLS identity" }
        buffer.copyOf(count)
    }
    private fun create(alias: String): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(KEY_BITS).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true)
            // SPEC-DEVIATION: §3.2 D6 — DEV-007 approved separate non-biometric TLS wrapping key; see docs/known-gaps.md.
            .setUserAuthenticationRequired(false).setIsStrongBoxBacked(true).build())
        val key = generator.generateKey()
        try { verify(key); return key }
        catch (failure: Exception) { keys().deleteEntry(alias); throw failure }
    }
    private fun verify(key: SecretKey) {
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(key.encoded == null && info.keySize == KEY_BITS && info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX) {
            "Non-exportable StrongBox TLS wrapping key required"
        }
        check(!info.isUserAuthenticationRequired) { "Unexpected TLS wrapping key policy" }
    }
    private companion object {
        val lock = Any()
        val MAGIC = "SYTLS001".toByteArray(Charsets.US_ASCII)
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_BITS = 256
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
        const val MAX_KEY_BYTES = 4096
        const val MAX_ENROLLMENT_BYTES = 16384
    }
}
