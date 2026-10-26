package com.sy.syauth.android.vault

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.File

// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultEnrollmentSessionTest {
    private fun session(): VaultEnrollmentSession {
        val root = System.getenv("SYAUTH_NATIVE_TEST_ROOT")
        org.junit.Assume.assumeNotNull(root)
        System.setProperty("jna.library.path", File(root!!, "target/debug").absolutePath)
        val binding = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 2 }
        return VaultEnrollmentSession(VaultEnrollmentDraft.create(binding, ByteArray(32) { 1 }, byteArrayOf(1),
            "AA:BB:CC:DD:EE:FF", "syauth.vault.test-session", "test host", "test account"))
    }

    @Test fun exportDoesNotSubstituteForExplicitComparison() {
        session().use { session ->
            val context = ApplicationProvider.getApplicationContext<android.content.Context>()
            assertThrows(IllegalStateException::class.java) { session.commitCompared(context, true) }
            session.markExported(session.publicRecord())
            assertThrows(IllegalStateException::class.java) { session.commitCompared(context, false) }
            assertEquals(64, session.fingerprint.length)
        }
    }

    @Test fun alteredExportAndClosedDraftCannotBeConfirmed() {
        val session = session()
        val bytes = session.publicRecord()
        val original = bytes.copyOf()
        bytes[0] = 1
        assertThrows(IllegalArgumentException::class.java) { session.markExported(bytes) }
        assertArrayEquals(original, session.publicRecord())
        session.close()
        session.close()
        assertThrows(IllegalStateException::class.java) { session.publicRecord() }
        assertThrows(IllegalStateException::class.java) { session.markExported(original) }
    }

    @Test fun documentReadIsBoundedAndRejectsStalledStreams() {
        assertArrayEquals(byteArrayOf(1, 2), readPublicOffer(ByteArrayInputStream(byteArrayOf(1, 2))))
        assertEquals(16384, readPublicOffer(ByteArrayInputStream(ByteArray(16384))).size)
        assertThrows(IllegalArgumentException::class.java) { readPublicOffer(ByteArrayInputStream(ByteArray(16385))) }
        val stalled = object : java.io.InputStream() {
            override fun read(): Int = 0
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int = 0
        }
        assertThrows(IllegalStateException::class.java) { readPublicOffer(stalled) }
    }
}
