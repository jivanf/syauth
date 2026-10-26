package com.sy.syauth.android.vault

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/** Public enrollment metadata. Construction validates shape, not enrollment consent. */
class VaultEnrollment(
    binding: ByteArray, phoneIdentity: ByteArray, hostCertificate: ByteArray, phoneCertificate: ByteArray,
    val peerId: String, val keyAlias: String, val hostName: String, val accountName: String,
) {
    val binding = VaultBinding(binding)
    val tlsKeyAlias: String get() = "syauth.tls." + keyAlias.removePrefix("syauth.vault.")
    private val bindingBytes = binding.copyOf()
    init {
        require(peerId.matches(Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}")) && peerId != "00:00:00:00:00:00")
        require(keyAlias.matches(Regex("syauth\\.vault\\.[A-Za-z0-9._-]{1,128}")))
        require(listOf(hostName, accountName).all { it.length in 1..MAX_LABEL_CHARS && it.all { char -> char in ' '..'~' } && it.isNotBlank() })
    }
    private val identity = phoneIdentity.also { require(it.size == IDENTITY_BYTES) }.copyOf().also { require(it.any { byte -> byte != 0.toByte() }) }
    private val hostCert = hostCertificate.also { require(it.size in 1..MAX_CERT_BYTES) }.copyOf()
    private val phoneCert = phoneCertificate.also { require(it.size in 1..MAX_CERT_BYTES) }.copyOf()
    fun matchesBond(peerId: String, phoneIdentity: ByteArray): Boolean =
        this.peerId == peerId && java.security.MessageDigest.isEqual(identity, phoneIdentity)
    /** Full public-record SHA-256 for out-of-band comparison; not proof of consent. */
    fun confirmationFingerprint(): String = java.security.MessageDigest.getInstance("SHA-256")
        .digest(encode()).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    /** Validate certificate/key compatibility without networking; consumes and wipes key. */
    fun validateIdentity(privateKey: ByteArray) {
        try { uniffi.syauth_mobile.VaultSession(hostCert, phoneCert, privateKey).use { it.cancel() } }
        finally { privateKey.fill(0) }
    }
    /** Consumes and wipes the decrypted TLS identity, including native-constructor failures. */
    fun openSession(privateKey: ByteArray, opening: ByteArray, valueLimit: Int): uniffi.syauth_mobile.VaultBleSession = try {
        uniffi.syauth_mobile.VaultBleSession(hostCert, phoneCert, privateKey, opening, valueLimit.toUInt())
    } finally { privateKey.fill(0) }
    /** Local public-record encoding; contains neither TLS private key nor vault data. */
    fun encode(): ByteArray = ByteArrayOutputStream().also { bytes ->
        DataOutputStream(bytes).use { out ->
            out.writeUTF(MAGIC)
            for (field in listOf(bindingBytes, identity, hostCert, phoneCert)) { out.writeInt(field.size); out.write(field) }
            for (field in listOf(peerId, keyAlias, hostName, accountName)) out.writeUTF(field)
        }
    }.toByteArray()

    companion object {
        private const val IDENTITY_BYTES = 32
        private const val MAX_CERT_BYTES = 4096
        private const val MAX_RECORD_BYTES = 16384
        private const val MAX_LABEL_CHARS = 128
        private const val MAGIC = "SYVENR01"

        /** Strict bounded parser; successful decoding does not grant enrollment consent. */
        fun decode(bytes: ByteArray): VaultEnrollment {
            require(bytes.size <= MAX_RECORD_BYTES)
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                require(input.readUTF() == MAGIC)
                fun field(): ByteArray {
                    val size = input.readInt()
                    require(size in 1..MAX_CERT_BYTES && size <= input.available())
                    return ByteArray(size).also { input.readFully(it) }
                }
                val result = VaultEnrollment(field(), field(), field(), field(), input.readUTF(), input.readUTF(), input.readUTF(), input.readUTF())
                require(input.available() == 0)
                result
            }
        }
    }
}
