package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Test

class VaultBindingTest {
    private fun binding() = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 }
    @Test fun rejectsMalformedEnrollment() {
        for (bytes in listOf(ByteArray(0), ByteArray(108), binding().copyOf(109), binding().also { it[0] = 0 })) {
            assertThrows(IllegalArgumentException::class.java) { VaultBinding(bytes) }
        }
    }
    @Test fun matchesOnlyExactEnrollment() {
        val bytes = binding()
        val enrollment = VaultBinding(bytes)
        assertTrue(enrollment.matches(bytes))
        for (index in bytes.indices) assertFalse(enrollment.matches(bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }))
    }
    @Test fun rejectsEmptyIdentitiesAndSentinelUid() {
        for (offset in listOf(12, 44, 76)) {
            assertThrows(IllegalArgumentException::class.java) { VaultBinding(binding().also { it.fill(0, offset, offset + 32) }) }
        }
        assertThrows(IllegalArgumentException::class.java) { VaultBinding(binding().also { it.fill(-1, 8, 12) }) }
    }
}
