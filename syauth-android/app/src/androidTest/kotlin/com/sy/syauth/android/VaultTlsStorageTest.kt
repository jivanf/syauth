// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.sy.syauth.android.vault.VaultTlsStorage
import com.sy.syauth.android.vault.VaultEnrollment
import java.io.File
import java.security.KeyStore
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.syauth_mobile.VaultIdentity
import uniffi.syauth_mobile.VaultSession

/** Disposable native TLS identity only; no real enrollment or vault is accessed. */
@RunWith(AndroidJUnit4::class)
class VaultTlsStorageTest {
    @Test fun persistsCiphertextRejectsTamperingAndNeverReplacesIdentity() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val alias = "syauth.tls.test.${UUID.randomUUID()}"
        val directory = File(context.noBackupFilesDir, alias).apply { mkdir() }
        val aad = "synthetic-enrollment".toByteArray()
        val identity = VaultIdentity()
        val certificate = identity.certificate()
        val source = try { identity.takePrivateKey() } finally { identity.close() }
        val enrollment = VaultEnrollment("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 },
            ByteArray(32) { 7 }, certificate, certificate, "AA:BB:CC:DD:EE:FF", "syauth.vault.test", "test", "test")
        val store = VaultTlsStorage(directory)
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val valid = source.copyOf()
            enrollment.validateIdentity(valid)
            assertTrue(valid.all { it == 0.toByte() })
            val invalid = ByteArray(48) { 1 }
            assertThrows(Exception::class.java) { enrollment.validateIdentity(invalid) }
            assertTrue(invalid.all { it == 0.toByte() })
            val input = source.copyOf()
            store.save(alias, aad, input)
            assertTrue(input.all { it == 0.toByte() })
            assertNull(keys.getKey(alias, null).encoded)
            val info = javax.crypto.SecretKeyFactory.getInstance("AES", "AndroidKeyStore")
                .getKeySpec(keys.getKey(alias, null) as javax.crypto.SecretKey, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            assertEquals(android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX, info.securityLevel)
            assertFalse(info.isUserAuthenticationRequired)
            VaultTlsStorage(directory).withIdentity(alias, aad) { recovered -> assertArrayEquals(source, recovered) }
            store.withIdentity(alias, aad) { recovered ->
                VaultSession(certificate, certificate, recovered.copyOf()).use { session ->
                    assertFalse(session.isReady())
                }
            }
            var observed: ByteArray? = null
            assertThrows(IllegalStateException::class.java) {
                store.withIdentity(alias, aad) { recovered -> observed = recovered; error("synthetic consumer failure") }
            }
            assertTrue(observed!!.all { it == 0.toByte() })
            val duplicate = source.copyOf()
            assertThrows(IllegalStateException::class.java) { store.save(alias, aad, duplicate) }
            assertTrue(duplicate.all { it == 0.toByte() })
            assertThrows(Exception::class.java) { store.withIdentity(alias, "wrong".toByteArray()) { fail("wrong enrollment accepted") } }
            val file = directory.listFiles()!!.single()
            val ciphertext = file.readBytes()
            assertFalse(ciphertext.contentEquals(source))
            file.writeBytes(ciphertext.also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() })
            assertThrows(Exception::class.java) { store.withIdentity(alias, aad) { fail("tampered identity accepted") } }
        } finally {
            keys.deleteEntry(alias)
            directory.listFiles()?.forEach { it.delete() }
            directory.delete()
            source.fill(0)
        }
    }
}
