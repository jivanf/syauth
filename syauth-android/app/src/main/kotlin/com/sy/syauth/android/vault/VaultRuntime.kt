package com.sy.syauth.android.vault

import android.content.Context
import com.sy.syauth.android.bond.loadPersistedBond
import java.security.MessageDigest
import uniffi.syauth_mobile.VaultBleSession

/** Wires explicitly enrolled metadata to the existing BLE channel; never enrolls implicitly. */
object VaultRuntime {
    fun create(context: Context, peerId: String, writePackets: (List<ByteArray>) -> Boolean): VaultCoordinator? {
        val enrollment = load(context, peerId) ?: return null
        val storage = VaultTlsStorage(context.noBackupFilesDir)
        return VaultCoordinator(enrollment.binding, { opening, limit ->
            var session: VaultBleSession? = null
            storage.withIdentity(enrollment.tlsKeyAlias, enrollment.encode()) { key ->
                session = enrollment.openSession(key, opening, limit)
            }
            checkNotNull(session)
        }, writePackets, { approval ->
            VaultApprovalUi.launch(context, approval, enrollment.keyAlias, enrollment.hostName, enrollment.accountName)
        }, isEnrollmentCurrent = { isCurrent(context, enrollment) })
    }

    internal fun isCurrent(context: Context, enrollment: VaultEnrollment): Boolean {
        val current = load(context, enrollment.peerId) ?: return false
        return MessageDigest.isEqual(current.encode(), enrollment.encode())
    }

    private fun load(context: Context, peerId: String): VaultEnrollment? = runCatching {
        val bond = loadPersistedBond(context.filesDir) ?: return null
        try {
            if (bond.peerId != peerId) return null
            VaultEnrollmentStore(context.noBackupFilesDir).load(peerId, bond.phonePubkey)
        } finally { bond.bondKey.fill(0) }
    }.getOrNull()
}
