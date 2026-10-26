// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import uniffi.syauth_mobile.VaultIdentity
import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultEnrollmentDraftTest {
    @get:Rule val directory = TemporaryFolder()
    private fun context() = object : ContextWrapper(ApplicationProvider.getApplicationContext()) {
        override fun getFilesDir() = File(directory.root, "files").apply { mkdirs() }
        override fun getNoBackupFilesDir() = File(directory.root, "no-backup").apply { mkdirs() }
    }
    @Test fun discardedDraftCannotExportOrCommit() {
        native()
        VaultIdentity().use { host ->
            val draft = VaultEnrollmentDraft.create(binding(), ByteArray(32) { 7 }, host.certificate(),
                "AA:BB:CC:DD:EE:FF", "syauth.vault.draft", "host", "account")
            assertTrue(draft.publicRecord().isNotEmpty())
            draft.close()
            assertThrows(IllegalStateException::class.java) { draft.publicRecord() }
            assertThrows(IllegalStateException::class.java) { draft.commitAfterComparison(ApplicationProvider.getApplicationContext(), "") }
            draft.close()
        }
    }
    private fun native() {
        val root = System.getenv("SYAUTH_NATIVE_TEST_ROOT")
        assumeNotNull(root)
        System.setProperty("jna.library.path", File(root!!, "target/debug").absolutePath)
    }
    @Test fun mismatchedComparisonAndFailedInstallBothConsumeDraftWithoutWriting() {
        native()
        val context = context()
        VaultIdentity().use { host ->
            for (matches in listOf(false, true)) {
                VaultEnrollmentDraft.create(binding(), ByteArray(32) { 7 }, host.certificate(),
                    "AA:BB:CC:DD:EE:FF", "syauth.vault.draft", "host", "account").use { draft ->
                    val fingerprint = VaultEnrollment.decode(draft.publicRecord()).confirmationFingerprint()
                    assertThrows(if (matches) IllegalStateException::class.java else IllegalArgumentException::class.java) {
                        draft.commitAfterComparison(context, if (matches) fingerprint else "0".repeat(64))
                    }
                    assertThrows(IllegalStateException::class.java) { draft.publicRecord() }
                    assertTrue(context.noBackupFilesDir.listFiles()!!.isEmpty())
                }
            }
        }
    }
    private fun binding() = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 }
    @Test fun publicExportIsDefensiveAndEachDraftGetsItsOwnIdentity() {
        native()
        VaultIdentity().use { host ->
            fun draft() = VaultEnrollmentDraft.create(binding(), ByteArray(32) { 7 }, host.certificate(),
                "AA:BB:CC:DD:EE:FF", "syauth.vault.draft", "host", "account")
            draft().use { first -> draft().use { second ->
                val snapshot = first.publicRecord()
                first.publicRecord().fill(0)
                assertArrayEquals(snapshot, first.publicRecord())
                assertFalse(snapshot.contentEquals(second.publicRecord()))
            } }
        }
    }
}
