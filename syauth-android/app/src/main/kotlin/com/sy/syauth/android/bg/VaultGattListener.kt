package com.sy.syauth.android.bg

import java.util.UUID

/** S-022 characteristic IDs pinned in docs/vault-channel.md. */
val VAULT_NOTIFY_UUID: UUID = UUID.fromString("d433ae60-2d71-4a89-b060-b5b5e355a201")
val VAULT_WRITE_UUID: UUID = UUID.fromString("d433ae60-2d71-4a89-b060-b5b5e355a202")

/** Enrolled vault coordinator; readiness and packets never imply biometric consent. */
interface VaultGattListener {
    fun onReady(valueLimit: Int)
    fun onPacket(packet: ByteArray)
    fun onDisconnected()
}
