// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.bg

import android.bluetooth.BluetoothManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.sy.syauth.android.vault.VaultBinding
import com.sy.syauth.android.vault.VaultCoordinator
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultManagedClientTest {
    @Test fun ownsCoordinatorUntilStopAndRecreatesOnRestart() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val client = PersistentGattClient(context, context.getSystemService(BluetoothManager::class.java).adapter,
            "AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF", { _, _ -> })
        var generations = 0
        var opened = 0
        lateinit var coordinator: VaultCoordinator
        val managed = PersistentManagedClient(client) {
            generations++
            VaultCoordinator(VaultBinding("SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) + ByteArray(96) { 1 }),
                { _, _ -> opened++; error("must not open after stop") }, { false }, { false }).also { coordinator = it }
        }
        try {
            managed.start(); managed.start()
            assertEquals(1, generations)
            managed.stop(); managed.stop()
            coordinator.onReady(61); coordinator.onPacket(ByteArray(22))
            assertEquals(0, opened)
            managed.start()
            assertEquals(2, generations)
        } finally { managed.stop() }
    }
}
