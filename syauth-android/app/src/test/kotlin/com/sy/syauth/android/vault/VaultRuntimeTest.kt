// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import com.sy.syauth.android.bond.BondRecord
import com.sy.syauth.android.bond.BondStore
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultRuntimeTest {
    @get:Rule val directory = TemporaryFolder()
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val identity = ByteArray(32) { 7 }
    private val context by lazy { object : ContextWrapper(ApplicationProvider.getApplicationContext()) {
        override fun getFilesDir() = java.io.File(directory.root, "files").apply { mkdirs() }
        override fun getNoBackupFilesDir() = java.io.File(directory.root, "no-backup").apply { mkdirs() }
    } }
    private fun provisionPublicRecord(): VaultEnrollment {
        BondStore(context.filesDir).save(BondRecord(peer, "host", ByteArray(32) { 2 }, "syauth.bond.test", identity))
        return VaultEnrollment("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
            identity, byteArrayOf(1), byteArrayOf(2), peer, "syauth.vault.test", "host", "account").also {
            VaultEnrollmentStore(context.noBackupFilesDir).saveConfirmed(it, peer, identity)
        }
    }
    @Test fun missingEnrollmentLeavesChannelDisabled() {
        assertNull(VaultRuntime.create(context, peer) { fail("unexpected radio write"); false })
    }
    @Test fun loadsOnlyMatchingBondAndDetectsRemoval() {
        val enrollment = provisionPublicRecord()
        assertTrue(VaultRuntime.isCurrent(context, enrollment))
        assertNull(VaultRuntime.create(context, "AA:BB:CC:DD:EE:00") { false })
        VaultRuntime.create(context, peer) { false }!!.close()
        assertTrue(BondStore(context.filesDir).storePath.delete())
        assertFalse(VaultRuntime.isCurrent(context, enrollment))
        assertNull(VaultRuntime.create(context, peer) { false })
    }
    @Test fun changedMetadataOrPhoneIdentityInvalidatesRunningEnrollment() {
        val enrollment = provisionPublicRecord()
        assertEquals("syauth.tls.test", enrollment.tlsKeyAlias)
        val file = java.io.File(context.noBackupFilesDir, "vault-enrollment.bin")
        val encoded = file.readBytes()
        file.writeBytes(encoded + byteArrayOf(0))
        assertFalse(VaultRuntime.isCurrent(context, enrollment))
        file.writeBytes(encoded)
        assertTrue(VaultRuntime.isCurrent(context, enrollment))
        BondStore(context.filesDir).save(BondRecord(peer, "host", ByteArray(32), "syauth.bond.other", ByteArray(32) { 8 }))
        assertFalse(VaultRuntime.isCurrent(context, enrollment))
    }
}
