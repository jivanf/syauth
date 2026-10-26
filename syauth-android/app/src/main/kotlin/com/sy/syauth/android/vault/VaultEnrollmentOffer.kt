package com.sy.syauth.android.vault

import android.content.Context
import com.sy.syauth.android.bond.loadPersistedBond
import java.io.ByteArrayInputStream
import java.io.DataInputStream

/** Untrusted public host proposal. Parsing does not create keys or establish consent. */
class VaultEnrollmentOffer private constructor(
    private val binding: ByteArray,
    private val phoneIdentity: ByteArray,
    private val hostCertificate: ByteArray,
    val peerId: String, val keyAlias: String, val hostName: String, val accountName: String,
) {
    init {
        VaultBinding(binding)
        require(phoneIdentity.size == IDENTITY_BYTES && phoneIdentity.any { it != 0.toByte() })
        require(peerId.matches(Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}")) && peerId != "00:00:00:00:00:00")
        require(keyAlias.matches(Regex("syauth\\.vault\\.[A-Za-z0-9._-]{1,128}")))
        require(listOf(hostName, accountName).all { it.length in 1..MAX_LABEL_CHARS && it.isNotBlank() })
    }
    fun matchesBond(peerId: String, identity: ByteArray): Boolean =
        this.peerId == peerId && java.security.MessageDigest.isEqual(phoneIdentity, identity)

    /** Explicit UI action only. Checks the existing bond before generating a draft; does not enroll. */
    fun createDraft(context: Context): VaultEnrollmentDraft {
        val bond = checkNotNull(runCatching { loadPersistedBond(context.filesDir) }.getOrNull()) { "Confirmed phone bond unavailable" }
        try {
            require(matchesBond(bond.peerId, bond.phonePubkey)) { "Offer does not match current bond" }
            VaultEnrollmentStore(context.noBackupFilesDir).requireAbsent()
            return VaultEnrollmentDraft.create(binding, phoneIdentity, hostCertificate, peerId, keyAlias, hostName, accountName)
        } finally { bond.bondKey.fill(0) }
    }

    companion object {
        private const val IDENTITY_BYTES = 32
        private const val MAX_RECORD_BYTES = 16384
        private const val MAX_FIELD_BYTES = 4096
        private const val MAX_LABEL_CHARS = 128

        /** Strict canonical ASCII/length parser, distinct from the completed phone record. */
        fun decode(bytes: ByteArray): VaultEnrollmentOffer {
            require(bytes.size <= MAX_RECORD_BYTES)
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                fun field(): ByteArray {
                    val size = input.readInt()
                    require(size in 1..MAX_FIELD_BYTES && size <= input.available())
                    return ByteArray(size).also { input.readFully(it) }
                }
                fun text(): String {
                    val size = input.readUnsignedShort()
                    require(size in 1..MAX_FIELD_BYTES && size <= input.available())
                    val value = ByteArray(size).also { input.readFully(it) }
                    require(value.all { it.toInt() in 32..126 })
                    return value.toString(Charsets.US_ASCII)
                }
                require(text() == "SYVOFR01")
                val offer = VaultEnrollmentOffer(field(), field(), field(), text(), text(), text(), text())
                require(input.available() == 0)
                offer
            }
        }
    }
}
