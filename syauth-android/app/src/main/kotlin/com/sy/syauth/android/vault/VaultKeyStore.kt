package com.sy.syauth.android.vault

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** S-022 key custody. Returned SecretKey objects are handles, never key bytes. */
class VaultKeyStore {
    /** Re-open a blob operation; authentication is required again, even after encryption. */
    fun prepareDecrypt(alias: String, nonce: ByteArray): Cipher {
        require(nonce.size == GCM_NONCE_BYTES) { "Invalid vault nonce length" }
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, load(alias), GCMParameterSpec(GCM_TAG_BITS, nonce))
        }
    }

    /** The returned operation must be authorized by BiometricPrompt's CryptoObject. */
    fun prepareEncrypt(alias: String): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.ENCRYPT_MODE, load(alias))
    }

    private fun load(alias: String): SecretKey {
        require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) { "Vault keys require Android 12+" }
        require(alias.matches(Regex("syauth\\.vault\\.[A-Za-z0-9._-]{1,128}"))) { "Invalid vault key alias" }
        val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
        return (store.getKey(alias, null) as? SecretKey
            ?: error("Vault enrollment key unavailable")).also { verify(it) }
    }

    /** Create a fresh per-use biometric AES key; never overwrite an existing alias. */
    fun create(alias: String): SecretKey {
        require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) { "Vault keys require Android 12+" }
        require(alias.matches(Regex("syauth\\.vault\\.[A-Za-z0-9._-]{1,128}"))) { "Invalid vault key alias" }
        val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
        check(!store.containsAlias(alias)) { "Vault key already exists; explicit re-enrollment required" }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(KEY_BITS)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(true)
                .build(),
        )
        val key = generator.generateKey()
        try {
            verify(key)
            return key
        } catch (error: Exception) {
            store.deleteEntry(alias)
            throw error
        }
    }

    private fun verify(key: SecretKey) {
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER)
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(key.encoded == null && info.keySize == KEY_BITS) { "Vault key must be non-exportable AES-256" }
        check(info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX) { "StrongBox vault key required" }
        check(info.isUserAuthenticationRequired && info.isUserAuthenticationRequirementEnforcedBySecureHardware) {
            "Hardware-enforced biometric authorization required"
        }
        check(info.userAuthenticationValidityDurationSeconds == 0 &&
            info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG) {
            "Fresh strong biometric authorization required for every operation"
        }
        check(info.isInvalidatedByBiometricEnrollment) { "Biometric enrollment must invalidate the vault key" }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val KEY_BITS = 256
        const val GCM_NONCE_BYTES = 12
        const val GCM_TAG_BITS = 128
    }
}
