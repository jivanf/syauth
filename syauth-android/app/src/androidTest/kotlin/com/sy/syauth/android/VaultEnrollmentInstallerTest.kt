// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android

import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.sy.syauth.android.bond.BondRecord
import com.sy.syauth.android.bond.BondStore
import com.sy.syauth.android.vault.*
import java.io.File
import java.security.KeyStore
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.syauth_mobile.VaultIdentity

/** Isolated synthetic bond, disposable TLS identity and test-only hardware aliases. */
@RunWith(AndroidJUnit4::class)
class VaultEnrollmentInstallerTest {
    @Test fun validatesBeforeWritingAndCommitsMetadataLastWithoutReplacingKeys() = install(false)
    @Test fun comparedDraftCommitsOnceAndRestoresItsNativeIdentity() = install(true)
    private fun install(fromDraft: Boolean) {
        val base = InstrumentationRegistry.getInstrumentation().targetContext
        val id = UUID.randomUUID().toString()
        val root = File(base.noBackupFilesDir, "installer-test-$id").apply { check(mkdir()) }
        val context = object : ContextWrapper(base) {
            override fun getFilesDir() = File(root, "files").apply { mkdirs() }
            override fun getNoBackupFilesDir() = File(root, "no-backup").apply { mkdirs() }
        }
        val peer = "AA:BB:CC:DD:EE:FF"
        val phoneIdentity = ByteArray(32) { 7 }
        val alias = "syauth.vault.test.$id"
        val tlsAlias = "syauth.tls.test.$id"
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val identity = VaultIdentity()
        val certificate = identity.certificate()
        val privateKey = try { identity.takePrivateKey() } finally { identity.close() }
        try {
            BondStore(context.filesDir).save(BondRecord(peer, "test", ByteArray(32) { 2 }, "test", phoneIdentity))
            var enrollment = VaultEnrollment("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
                phoneIdentity, certificate, certificate, peer, alias, "test", "test")
            val installer = VaultEnrollmentInstaller(context)
            val invalid = ByteArray(48) { 1 }
            assertThrows(Exception::class.java) { installer.installConfirmed(enrollment, invalid) }
            assertTrue(invalid.all { it == 0.toByte() })
            assertFalse(keys.containsAlias(alias))
            assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
            val conflicting = File(context.noBackupFilesDir, "$tlsAlias.bin").apply { writeBytes(byteArrayOf(1)) }
            val duplicateKey = privateKey.copyOf()
            assertThrows(IllegalStateException::class.java) { installer.installConfirmed(enrollment, duplicateKey) }
            assertTrue(duplicateKey.all { it == 0.toByte() })
            assertFalse(keys.containsAlias(alias))
            assertArrayEquals(byteArrayOf(1), conflicting.readBytes())
            assertTrue(conflicting.delete())
            if (fromDraft) {
                VaultEnrollmentDraft.create("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
                    phoneIdentity, certificate, peer, alias, "test", "test").use { draft ->
                    enrollment = VaultEnrollment.decode(draft.publicRecord())
                    val fingerprint = enrollment.confirmationFingerprint()
                    draft.commitAfterComparison(context, fingerprint)
                    assertThrows(IllegalStateException::class.java) { draft.commitAfterComparison(context, fingerprint) }
                }
                privateKey.fill(0)
            } else installer.installConfirmed(enrollment, privateKey)
            assertTrue(privateKey.all { it == 0.toByte() })
            assertTrue(keys.containsAlias(alias) && keys.containsAlias(tlsAlias))
            val records = VaultEnrollmentStore(context.noBackupFilesDir)
            assertArrayEquals(enrollment.encode(), records.load(peer, phoneIdentity)!!.encode())
            val retry = ByteArray(48) { 1 }
            assertThrows(IllegalStateException::class.java) { installer.installConfirmed(enrollment, retry) }
            assertTrue(retry.all { it == 0.toByte() })
            assertArrayEquals(enrollment.encode(), records.load(peer, phoneIdentity)!!.encode())
            VaultTlsStorage(context.noBackupFilesDir).withIdentity(tlsAlias, enrollment.encode()) { enrollment.validateIdentity(it.copyOf()) }
        } finally {
            privateKey.fill(0)
            keys.deleteEntry(alias); keys.deleteEntry(tlsAlias)
            for (directory in listOf(context.filesDir, context.noBackupFilesDir)) {
                directory.listFiles()?.forEach { it.delete() }; directory.delete()
            }
            root.delete()
        }
    }
}
