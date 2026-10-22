// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android

import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.sy.syauth.android.vault.VaultBiometricOperation
import com.sy.syauth.android.vault.VaultKeyStore
import java.security.KeyStore
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Explicit opt-in: four genuine biometric approvals, synthetic data only. */
@RunWith(AndroidJUnit4::class)
class VaultBiometricRoundTripTest {
    @Test
    fun hardwareRoundtripRejectsWrongBindingAndModifiedCiphertext() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("vaultBiometricTest") == "true")
        val alias = "syauth.vault.test.${UUID.randomUUID()}"
        val keys = VaultKeyStore()
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val binding = "synthetic-account/host/enrollment".toByteArray()
        val plaintext = ByteArray(32) { it.toByte() }
        try {
            keys.create(alias)
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var activity: FragmentActivity
                scenario.onActivity { activity = it }
                val encrypt = authorize(activity, keys.prepareEncrypt(alias), "1/4: Encrypt test data")
                encrypt.updateAAD(binding)
                val encrypted = encrypt.doFinal(plaintext)
                val nonce = encrypt.iv
                val decrypt = authorize(activity, keys.prepareDecrypt(alias, nonce), "2/4: Decrypt test data")
                decrypt.updateAAD(binding)
                val recovered = decrypt.doFinal(encrypted)
                assertArrayEquals(plaintext, recovered)
                recovered.fill(0)

                val wrongBinding = authorize(activity, keys.prepareDecrypt(alias, nonce), "3/4: Reject wrong enrollment")
                wrongBinding.updateAAD("different-enrollment".toByteArray())
                expectTagFailure(wrongBinding, encrypted)

                val modified = authorize(activity, keys.prepareDecrypt(alias, nonce), "4/4: Reject modified data")
                modified.updateAAD(binding)
                val corrupt = encrypted.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                expectTagFailure(modified, corrupt)
            }
        } finally {
            plaintext.fill(0)
            store.deleteEntry(alias)
        }
    }

    private fun authorize(activity: FragmentActivity, cipher: Cipher, subtitle: String): Cipher = runBlocking {
        withTimeout(120_000L) {
            VaultBiometricOperation.authorize(activity, "syauth security test", subtitle, cipher)
        }
    }

    private fun expectTagFailure(cipher: Cipher, ciphertext: ByteArray) {
        try {
            cipher.doFinal(ciphertext)
            fail("Unauthentic blob must never release plaintext")
        } catch (_: AEADBadTagException) {
            // Hardware authenticated encryption rejected the altered context/data.
        }
    }
}
