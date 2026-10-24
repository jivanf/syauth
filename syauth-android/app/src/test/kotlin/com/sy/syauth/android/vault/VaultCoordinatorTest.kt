package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Test

class VaultCoordinatorTest {
    @Test fun ignoresPacketsBeforeReadinessAndAfterClose() {
        val binding = VaultBinding("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 })
        val coordinator = VaultCoordinator(binding, { _, _ -> error("unexpected native session") }, { error("unexpected write") }, { error("unexpected prompt") })
        coordinator.onPacket(ByteArray(22))
        coordinator.close()
        coordinator.onReady(61)
        coordinator.onPacket(ByteArray(22))
    }
}
