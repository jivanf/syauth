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
class VaultEnrollmentInstallerTest {
    @get:Rule val directory = TemporaryFolder()
    @Test fun missingOrChangedBondCannotCreateEnrollmentAndInputIsWiped() {
        val context = object : ContextWrapper(ApplicationProvider.getApplicationContext()) {
            override fun getFilesDir() = java.io.File(directory.root, "files").apply { mkdirs() }
            override fun getNoBackupFilesDir() = java.io.File(directory.root, "no-backup").apply { mkdirs() }
        }
        val enrollment = VaultEnrollment("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
            ByteArray(32) { 7 }, byteArrayOf(1), byteArrayOf(2), "AA:BB:CC:DD:EE:FF", "syauth.vault.test", "host", "account")
        val key = ByteArray(48) { 1 }
        assertThrows(IllegalStateException::class.java) { VaultEnrollmentInstaller(context).installConfirmed(enrollment, key) }
        assertTrue(key.all { it == 0.toByte() })
        assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
        BondStore(context.filesDir).save(BondRecord("AA:BB:CC:DD:EE:FF", "host", ByteArray(32), "test", ByteArray(32) { 8 }))
        val retry = ByteArray(48) { 1 }
        assertThrows(IllegalArgumentException::class.java) { VaultEnrollmentInstaller(context).installConfirmed(enrollment, retry) }
        assertTrue(retry.all { it == 0.toByte() })
        assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
    }
}
