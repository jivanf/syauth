// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import java.io.File
import com.sy.syauth.android.bond.BondRecord
import com.sy.syauth.android.bond.BondStore

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultEnrollmentOfferTest {
    @get:Rule val directory = TemporaryFolder()
    private fun context() = object : ContextWrapper(ApplicationProvider.getApplicationContext()) {
        override fun getFilesDir() = File(directory.root, "files").apply { mkdirs() }
        override fun getNoBackupFilesDir() = File(directory.root, "no-backup").apply { mkdirs() }
    }
    @Test fun parsesBoundedPublicOfferWithoutCreatingIdentity() {
        val expected = javaClass.getResourceAsStream("/vault-offer.hex")!!.bufferedReader().use { it.readText().trim() }
        assertEquals(expected, encoded().joinToString("") { "%02x".format(it.toInt() and 255) })
        val offer = VaultEnrollmentOffer.decode(encoded())
        assertEquals("host", offer.hostName)
        assertEquals("account", offer.accountName)
        assertTrue(offer.matchesBond("AA:BB:CC:DD:EE:FF", ByteArray(32) { 1 }))
        assertFalse(offer.matchesBond("AA:BB:CC:DD:EE:FF", ByteArray(32) { 2 }))
    }
    @Test fun rejectsTruncationTrailingDataAndInvalidLengths() {
        val bytes = encoded()
        for (length in bytes.indices) assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(bytes.copyOf(length)) }
        for (bad in listOf(bytes + byteArrayOf(0), ByteArray(16385), bytes.copyOf().also { it[2] = 0 },
            bytes.copyOf().also { it[10] = 127 })) {
            assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(bad) }
        }
    }
    @Test fun missingOrDifferentBondCannotStartDraft() {
        val context = context()
        val offer = VaultEnrollmentOffer.decode(encoded())
        assertThrows(IllegalStateException::class.java) { offer.createDraft(context) }
        BondStore(context.filesDir).save(BondRecord("AA:BB:CC:DD:EE:FF", "host", ByteArray(32), "test", ByteArray(32) { 2 }))
        assertThrows(IllegalArgumentException::class.java) { offer.createDraft(context) }
        assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
        BondStore(context.filesDir).save(BondRecord("AA:BB:CC:DD:EE:FF", "host", ByteArray(32), "test", ByteArray(32) { 1 }))
        val existing = File(context.noBackupFilesDir, "vault-enrollment.bin").apply { writeBytes(byteArrayOf(1)) }
        assertThrows(IllegalStateException::class.java) { offer.createDraft(context) }
        assertArrayEquals(byteArrayOf(1), existing.readBytes())
    }
    @Test fun rejectsNoncanonicalIdentityAddressAliasAndLabels() {
        for ((start, end) in listOf(26 to 58, 58 to 90, 90 to 122, 126 to 158)) {
            val bytes = encoded().also { it.fill(0, start, end) }
            assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(bytes) }
        }
        for (text in listOf("    ", "host\nspoof", "h".repeat(129), "h\u202E")) {
            assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(encoded(text)) }
        }
        for (peer in listOf("aa:bb:cc:dd:ee:ff", "00:00:00:00:00:00", "AA:BB:CC:DD:EE:FF\n"))
            assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(encoded(peer = peer)) }
        for (alias in listOf("syauth.vault.", "syauth.vault../key", "other.key"))
            assertThrows(Exception::class.java) { VaultEnrollmentOffer.decode(encoded(alias = alias)) }
    }
    @Test fun matchingOfferCreatesOnlyEphemeralDraftAndOwnsItsPublicInputs() {
        val root = System.getenv("SYAUTH_NATIVE_TEST_ROOT")
        org.junit.Assume.assumeNotNull(root)
        System.setProperty("jna.library.path", File(root!!, "target/debug").absolutePath)
        val context = context()
        BondStore(context.filesDir).save(BondRecord("AA:BB:CC:DD:EE:FF", "host", ByteArray(32), "test", ByteArray(32) { 1 }))
        uniffi.syauth_mobile.VaultIdentity().use { host ->
            val bytes = encoded(certificate = host.certificate())
            val offer = VaultEnrollmentOffer.decode(bytes)
            bytes.fill(0)
            offer.createDraft(context).use { draft ->
                assertTrue(VaultEnrollment.decode(draft.publicRecord()).matchesBond(offer.peerId, ByteArray(32) { 1 }))
                assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
            }
        }
    }
    private fun encoded(host: String = "host", peer: String = "AA:BB:CC:DD:EE:FF", alias: String = "syauth.vault.test", certificate: ByteArray = byteArrayOf(1)) = ByteArrayOutputStream().also { bytes -> DataOutputStream(bytes).use { out ->
        out.writeUTF("SYVOFR01")
        for (field in listOf("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 }, ByteArray(32) { 1 }, certificate)) {
            out.writeInt(field.size); out.write(field)
        }
        for (field in listOf(peer, alias, host, "account")) out.writeUTF(field)
    } }.toByteArray()
}
