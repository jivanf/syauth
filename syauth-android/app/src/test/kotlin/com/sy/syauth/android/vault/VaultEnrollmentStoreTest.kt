// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultEnrollmentStoreTest {
    @get:Rule val directory = TemporaryFolder()
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val identity = ByteArray(32) { 7 }
    @Test fun preflightRejectsPartialRecordsWithoutWriting() {
        val store = VaultEnrollmentStore(directory.root)
        store.requireAbsent()
        for (suffix in listOf("", ".new", ".bak")) {
            val file = java.io.File(directory.root, "vault-enrollment.bin$suffix")
            file.writeBytes(byteArrayOf(7))
            assertThrows(IllegalStateException::class.java) { store.requireAbsent() }
            assertArrayEquals(byteArrayOf(7), file.readBytes())
            assertTrue(file.delete())
        }
    }
    private fun enrollment() = VaultEnrollment("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
        identity, byteArrayOf(1), byteArrayOf(2), peer, "syauth.vault.test", "host", "account")
    @Test fun reloadsConfirmedPublicRecordAndRefusesReplacement() {
        val store = VaultEnrollmentStore(directory.root)
        assertNull(store.load(peer, identity))
        val value = enrollment()
        store.saveConfirmed(value, peer, identity)
        assertArrayEquals(value.encode(), VaultEnrollmentStore(directory.root).load(peer, identity)!!.encode())
        assertThrows(IllegalStateException::class.java) { store.saveConfirmed(value, peer, identity) }
    }
    @Test fun mismatchedBondCannotLoadOrSave() {
        val store = VaultEnrollmentStore(directory.root)
        assertThrows(IllegalArgumentException::class.java) { store.saveConfirmed(enrollment(), peer, ByteArray(32) { 8 }) }
        assertTrue(directory.root.listFiles()!!.isEmpty())
        store.saveConfirmed(enrollment(), peer, identity)
        assertThrows(IllegalArgumentException::class.java) { store.load("AA:BB:CC:DD:EE:00", identity) }
        assertThrows(IllegalArgumentException::class.java) { store.load(peer, ByteArray(32) { 8 }) }
        assertNotNull(store.load(peer, identity))
    }
    @Test fun corruptOrOversizedRecordFailsWithoutReplacement() {
        val store = VaultEnrollmentStore(directory.root)
        val file = java.io.File(directory.root, "vault-enrollment.bin")
        for (body in listOf(ByteArray(0), ByteArray(16385))) {
            file.writeBytes(body)
            assertThrows(Exception::class.java) { store.load(peer, identity) }
            assertThrows(IllegalStateException::class.java) { store.saveConfirmed(enrollment(), peer, identity) }
            assertArrayEquals(body, file.readBytes())
        }
    }
}
