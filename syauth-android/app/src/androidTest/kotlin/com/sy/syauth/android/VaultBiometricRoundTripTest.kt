// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android

import androidx.fragment.app.FragmentActivity
import android.content.ContextWrapper
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.sy.syauth.android.vault.VaultBiometricOperation
import com.sy.syauth.android.vault.VaultKeyStore
import com.sy.syauth.android.vault.VaultEnrollment
import com.sy.syauth.android.vault.VaultEnrollmentInstaller
import com.sy.syauth.android.bond.BondRecord
import com.sy.syauth.android.bond.BondStore
import java.io.File
import uniffi.syauth_mobile.VaultIdentity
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
    fun replacementKeyRejectsRetiredCiphertextAndAcceptsFreshData() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("vaultRecoveryTest") == "true")
        val alias = "syauth.vault.test.${UUID.randomUUID()}"
        val replacement = "$alias.replacement"
        val keys = VaultKeyStore()
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val plaintext = ByteArray(32) { it.toByte() }
        val binding = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 9 }
        keys.create(alias)
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var activity: FragmentActivity
                scenario.onActivity { activity = it }
                val old = authorize(activity, keys.prepareEncrypt(alias), "1/4: Encrypt disposable recovery data")
                old.updateAAD(binding)
                val ciphertext = old.doFinal(plaintext)
                val nonce = old.iv
                store.deleteEntry(alias)
                org.junit.Assert.assertThrows(IllegalStateException::class.java) { keys.prepareDecrypt(alias, nonce) }
                keys.create(replacement)
                val rejected = authorize(activity, keys.prepareDecrypt(replacement, nonce), "2/4: Reject retired-key data")
                rejected.updateAAD(binding)
                expectTagFailure(rejected, ciphertext)
                val fresh = authorize(activity, keys.prepareEncrypt(replacement), "3/4: Encrypt with replacement key")
                fresh.updateAAD(binding)
                val freshCiphertext = fresh.doFinal(plaintext)
                val decrypt = authorize(activity, keys.prepareDecrypt(replacement, fresh.iv), "4/4: Verify replacement recovery")
                decrypt.updateAAD(binding)
                val recovered = decrypt.doFinal(freshCiphertext)
                try { assertArrayEquals(plaintext, recovered) } finally { recovered.fill(0) }
            }
        } finally { plaintext.fill(0); store.deleteEntry(alias); store.deleteEntry(replacement) }
    }
    @Test
    fun hardwareRoundtripRejectsWrongBindingAndModifiedCiphertext() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("vaultBiometricTest") == "true")
        val alias = "syauth.vault.test.${UUID.randomUUID()}"
        val keys = VaultKeyStore()
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val binding = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 }
        val base = InstrumentationRegistry.getInstrumentation().targetContext
        val root = File(base.noBackupFilesDir, "biometric-$alias").apply { check(mkdir()) }
        val context = object : ContextWrapper(base) {
            override fun getFilesDir() = File(root, "files").apply { mkdirs() }
            override fun getNoBackupFilesDir() = File(root, "no-backup").apply { mkdirs() }
        }
        val tlsAlias = alias.replace("syauth.vault.", "syauth.tls.")
        val plaintext = ByteArray(32) { it.toByte() }
        try {
            val peer = "AA:BB:CC:DD:EE:FF"
            val phoneIdentity = ByteArray(32) { 7 }
            BondStore(context.filesDir).save(BondRecord(peer, "test", ByteArray(32) { 2 }, "test", phoneIdentity))
            VaultIdentity().use { identity ->
                val certificate = identity.certificate()
                val enrollment = VaultEnrollment(binding, phoneIdentity, certificate, certificate, peer, alias, "test", "test")
                VaultEnrollmentInstaller(context).installConfirmed(enrollment, identity.takePrivateKey())
            }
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
            store.deleteEntry(tlsAlias)
            for (directory in listOf(context.filesDir, context.noBackupFilesDir)) {
                directory.listFiles()?.forEach { it.delete() }; directory.delete()
            }
            root.delete()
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
