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
class VaultTlsStorageValidationTest {
    @get:Rule val directory = TemporaryFolder()
    @Test fun invalidInputIsRejectedAndWipedBeforeKeystoreAccess() {
        val store = VaultTlsStorage(directory.root)
        for (alias in listOf("", "syauth.vault.test", "syauth.tls../key", "syauth.tls.")) {
            val key = ByteArray(48) { 7 }
            assertThrows(IllegalArgumentException::class.java) { store.save(alias, byteArrayOf(1), key) }
            assertTrue(key.all { it == 0.toByte() })
        }
        for (length in listOf(0, 4097)) {
            val key = ByteArray(length) { 7 }
            assertThrows(IllegalArgumentException::class.java) { store.save("syauth.tls.test", byteArrayOf(1), key) }
            assertTrue(key.all { it == 0.toByte() })
        }
        assertTrue(directory.root.listFiles()!!.isEmpty())
    }
    @Test fun missingOrMalformedCiphertextNeverCallsConsumer() {
        val store = VaultTlsStorage(directory.root)
        assertThrows(Exception::class.java) { store.withIdentity("syauth.tls.test", byteArrayOf(1)) { fail("unexpected plaintext") } }
        val file = java.io.File(directory.root, "syauth.tls.test.bin")
        for (size in listOf(0, 8, 36, 4133)) {
            file.writeBytes(ByteArray(size))
            assertThrows(Exception::class.java) { store.withIdentity("syauth.tls.test", byteArrayOf(1)) { fail("unexpected plaintext") } }
        }
    }
}
