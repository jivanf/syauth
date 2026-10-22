// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.sy.syauth.android.vault.VaultKeyStore
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

/** Capability probe only: does not enroll or read any real vault material. */
@RunWith(AndroidJUnit4::class)
class VaultHardwareCapabilityTest {
    @Test(expected = IllegalArgumentException::class)
    fun decryptionRejectsInvalidNonceLength() {
        VaultKeyStore().prepareDecrypt("syauth.vault.test.absent", ByteArray(11))
    }

    @Test(expected = IllegalArgumentException::class)
    fun encryptionRejectsUnrelatedKeyNamespace() {
        VaultKeyStore().prepareEncrypt("unrelated.test.key")
    }

    @Test(expected = IllegalArgumentException::class)
    fun unrelatedKeyNamespaceIsRejected() {
        VaultKeyStore().create("unrelated.test.key")
    }

    @Test
    fun strongBoxAesIsNonExportableAndRejectsUseWithoutBiometrics() {
        val alias = "syauth.vault.test.${UUID.randomUUID()}"
        val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
        try {
            val key = VaultKeyStore().create(alias)
            try {
                VaultKeyStore().create(alias)
                fail("Existing enrollment must not be overwritten")
            } catch (_: IllegalStateException) {
                assertTrue(store.containsAlias(alias))
            }
            assertNull("hardware AES key must not be exportable", key.encoded)
            val factory = SecretKeyFactory.getInstance(key.algorithm, PROVIDER)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            assertEquals(KeyProperties.SECURITY_LEVEL_STRONGBOX, info.securityLevel)
            assertTrue(info.isUserAuthenticationRequired)
            assertTrue(info.isUserAuthenticationRequirementEnforcedBySecureHardware)
            assertEquals(0, info.userAuthenticationValidityDurationSeconds)
            assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, info.userAuthenticationType)
            try {
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, key)
                    doFinal(byteArrayOf(1, 2, 3))
                }
                fail("AES operation succeeded without biometric authorization")
            } catch (_: UserNotAuthenticatedException) {
                // Expected hardware-enforced denial, not a UI-only consent check.
            } catch (error: javax.crypto.IllegalBlockSizeException) {
                // Pixel API 36 wraps the KeyMint denial at doFinal, not init.
                val cause = error.cause as? android.security.KeyStoreException
                    ?: throw error
                assertEquals(
                    android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED,
                    cause.numericErrorCode,
                )
                assertTrue(cause.requiresUserAuthentication())
            }
        } finally {
            store.deleteEntry(alias)
        }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}
