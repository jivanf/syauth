// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Test

class VaultEnrollmentTest {
    @Test fun confirmationFingerprintMatchesIndependentRecordVector() {
        assertEquals(
            "27c0326a427ae0e18d6f40a541a82cbd0976fab821b02238194c03c492b7a2e2",
            enrollment().confirmationFingerprint(),
        )
    }
    @Test fun rejectsTruncationTrailingBytesAndOversizedRecords() {
        val bytes = enrollment().encode()
        for (length in bytes.indices) assertThrows(Exception::class.java) { VaultEnrollment.decode(bytes.copyOf(length)) }
        for (invalid in listOf(bytes + byteArrayOf(0), ByteArray(16385), bytes.copyOf().also { it[2] = 0 }))
            assertThrows(Exception::class.java) { VaultEnrollment.decode(invalid) }
    }
    @Test fun confirmationCoversEveryAcceptedSingleByteRecordChange() {
        val value = enrollment()
        val encoded = value.encode()
        for (index in encoded.indices) {
            val altered = encoded.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            val candidate = runCatching { VaultEnrollment.decode(altered) }.getOrNull() ?: continue
            assertNotEquals("Changed byte $index", value.confirmationFingerprint(), candidate.confirmationFingerprint())
        }
        assertEquals(value.confirmationFingerprint(), VaultEnrollment.decode(encoded).confirmationFingerprint())
    }
    @Test fun callerMutationCannotChangeEnrollment() {
        val identity = ByteArray(32) { 1 }
        val host = byteArrayOf(1)
        val phone = byteArrayOf(2)
        val value = enrollment(identity, host, phone)
        val before = value.encode()
        identity.fill(0); host.fill(0); phone.fill(0)
        assertArrayEquals(before, value.encode())
    }
    @Test fun publicRecordRoundtripPreservesIdentityAndBinding() {
        val value = enrollment()
        val encoded = value.encode()
        val restored = VaultEnrollment.decode(encoded)
        assertArrayEquals(encoded, restored.encode())
        assertTrue(restored.matchesBond(value.peerId, ByteArray(32) { 1 }))
        assertEquals(value.keyAlias, restored.keyAlias)
    }
    private fun enrollment(identity: ByteArray = ByteArray(32) { 1 }, host: ByteArray = byteArrayOf(1), phone: ByteArray = byteArrayOf(2), peer: String = "AA:BB:CC:DD:EE:FF", alias: String = "syauth.vault.test", label: String = "host") = VaultEnrollment(
        "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
        identity, host, phone, peer, alias, label, "account",
    )
    @Test fun rejectsMissingOrUnboundedIdentities() {
        for (identity in listOf(ByteArray(0), ByteArray(32), ByteArray(33) { 1 }))
            assertThrows(IllegalArgumentException::class.java) { enrollment(identity = identity) }
        for (cert in listOf(ByteArray(0), ByteArray(4097))) {
            assertThrows(IllegalArgumentException::class.java) { enrollment(host = cert) }
            assertThrows(IllegalArgumentException::class.java) { enrollment(phone = cert) }
        }
    }
    @Test(expected = IllegalArgumentException::class)
    fun rejectsEmptyEnrollment() {
        VaultEnrollment(ByteArray(0), ByteArray(0), ByteArray(0), ByteArray(0), "", "", "", "")
    }
    @Test fun matchesOnlyItsConfirmedBond() {
        val value = enrollment()
        assertTrue(value.matchesBond("AA:BB:CC:DD:EE:FF", ByteArray(32) { 1 }))
        assertFalse(value.matchesBond("AA:BB:CC:DD:EE:00", ByteArray(32) { 1 }))
        assertFalse(value.matchesBond("AA:BB:CC:DD:EE:FF", ByteArray(32) { 2 }))
    }
    @Test fun rejectsUnsafePeerAliasAndPromptLabels() {
        for (peer in listOf("", "aa:bb:cc:dd:ee:ff", "00:00:00:00:00:00", "AA:BB:CC:DD:EE:FF\n"))
            assertThrows(IllegalArgumentException::class.java) { enrollment(peer = peer) }
        for (alias in listOf("", "syauth.vault.", "other.key", "syauth.vault../key"))
            assertThrows(IllegalArgumentException::class.java) { enrollment(alias = alias) }
        for (label in listOf("", "host\nspoof", "host\u202E", "h".repeat(129)))
            assertThrows(IllegalArgumentException::class.java) { enrollment(label = label) }
    }
}
