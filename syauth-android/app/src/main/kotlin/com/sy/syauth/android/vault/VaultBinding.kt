package com.sy.syauth.android.vault

/** Exact canonical S-022 enrollment binding, never inferred from incoming requests. */
class VaultBinding(bytes: ByteArray) {
    private val expected = bytes.copyOf()
    init {
        require(expected.size == BINDING_BYTES && expected.copyOfRange(0, MAGIC_BYTES).contentEquals(MAGIC.toByteArray(Charsets.US_ASCII))) { "Invalid vault enrollment binding" }
        require((MAGIC_BYTES until IDENTITY_OFFSET).any { expected[it] != (-1).toByte() }) { "Invalid vault UID" }
        require((IDENTITY_OFFSET until BINDING_BYTES step IDENTITY_BYTES).all { start ->
            (start until start + IDENTITY_BYTES).any { expected[it] != 0.toByte() }
        }) { "Missing vault identity" }
    }
    fun matches(bytes: ByteArray): Boolean = java.security.MessageDigest.isEqual(expected, bytes)
    private companion object {
        const val MAGIC = "SYVBND01"
        const val MAGIC_BYTES = 8
        const val IDENTITY_OFFSET = 12
        const val IDENTITY_BYTES = 32
        const val BINDING_BYTES = 108
    }
}
