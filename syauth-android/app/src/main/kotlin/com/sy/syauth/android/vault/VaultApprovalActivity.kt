package com.sy.syauth.android.vault

import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import android.widget.Toast

/** Foreground host for a single in-process vault authorization. */
class VaultApprovalActivity : FragmentActivity() {
    private var ticket: VaultApprovalRegistry.Ticket? = null
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val token = intent.getStringExtra(EXTRA_TOKEN)
        val current = token?.let { registry.claim(it) }
        if (current == null) { finishAndRemoveTask(); return }
        ticket = current
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        val operation = lifecycleScope.launch { authorize(current) }
        lifecycleScope.launch { current.approval.cancelled.await(); operation.cancel(); finishAndRemoveTask() }
    }

    private suspend fun authorize(current: VaultApprovalRegistry.Ticket) {
        val request = current.approval.snapshot() ?: run { finishAndRemoveTask(); return }
        var stage = "prepare"
        try {
            val keys = VaultKeyStore()
            val cipher = when (request.kind.toInt()) {
                WRAP -> keys.prepareEncrypt(current.keyAlias)
                UNWRAP -> keys.prepareDecrypt(current.keyAlias, request.payload.copyOfRange(0, NONCE_BYTES))
                else -> error("Invalid vault operation")
            }
            stage = "biometric"
            VaultBiometricOperation.authorize(this, "Approve vault access", "${current.hostName} · ${current.accountName}", cipher)
            // Keystore AAD updates use the operation and therefore require its auth token.
            stage = "associated-data"
            cipher.updateAAD(request.binding)
            stage = "cryptography"
            val result = if (request.kind.toInt() == WRAP) {
                val encrypted = cipher.doFinal(request.payload)
                try { cipher.iv + encrypted } finally { encrypted.fill(0) }
            } else cipher.doFinal(request.payload, NONCE_BYTES, request.payload.size - NONCE_BYTES)
            if (current.approval.complete(result)) {
                Toast.makeText(this, "Approval sent", Toast.LENGTH_SHORT).show()
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            android.util.Log.w("syauth.vault", "Approval failed stage=$stage type=${failure.javaClass.simpleName}")
            current.approval.complete(ByteArray(0))
            Toast.makeText(this, "Vault approval unavailable or cancelled", Toast.LENGTH_SHORT).show()
        } finally {
            request.binding.fill(0)
            request.payload.fill(0)
            current.approval.complete(ByteArray(0))
            registry.release(current)
            finishAndRemoveTask()
        }
    }

    override fun onDestroy() {
        ticket?.let {
            it.approval.complete(ByteArray(0))
            registry.release(it)
            VaultApprovalUi.dismiss(this, it.token)
        }
        super.onDestroy()
    }

    internal companion object {
        val registry = VaultApprovalRegistry()
        const val EXTRA_TOKEN = "syauth.vault.approval.token"
        private const val WRAP = 1
        private const val UNWRAP = 2
        private const val NONCE_BYTES = 12
    }
}
